package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// Windows servicing state.
//
// The rules this collector follows, all of them because a silent empty answer is worse than a
// loud missing one:
//   - nothing here writes: no update is downloaded, installed or hidden, no policy is touched;
//   - every source records its own outcome ("ok", "failed: …", "unavailable"), so partial
//     coverage is visible instead of looking like a clean host;
//   - the Windows Update Agent is asked what it considers *applicable and not installed*,
//     which is Windows' own answer and the strongest evidence available on the endpoint;
//   - Win32_Product is never used (it triggers MSI reconfiguration and is unreliable).

// WindowsStateCollector gathers servicing identity, installed updates, applicable missing
// security updates, .NET versions, pending-reboot state, and packaged (MSIX/Store) applications.
type WindowsStateCollector struct {
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (c *WindowsStateCollector) Name() string { return "windows_state" }

func (c *WindowsStateCollector) exec(ctx context.Context, script string) ([]byte, error) {
	fn := c.Exec
	if fn == nil {
		fn = run
	}
	return fn(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
}

// windowsStateScript reads identity, hotfixes, .NET releases and pending-reboot flags.
const windowsStateScript = `$ErrorActionPreference='SilentlyContinue'
$k=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$kbs=@(Get-HotFix | ForEach-Object { $_.HotFixID } | Where-Object { $_ -like 'KB*' } | Sort-Object -Unique)
$dotnet=@()
$ndp='HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
if (Test-Path $ndp) { $r=(Get-ItemProperty $ndp).Release; if ($r) { $dotnet += "NET Framework 4.x ($r)" } }
$runtimes='HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedfx'
if (Test-Path $runtimes) { $dotnet += @(Get-ChildItem $runtimes | ForEach-Object { $_.PSChildName }) }
$pending=@()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS reboot pending' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update reboot required' }
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations') { $pending += 'pending file renames' }
$cbs=@()
$cbsRoot='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
if (Test-Path $cbsRoot) {
  foreach ($p in Get-ChildItem $cbsRoot | Where-Object { $_.PSChildName -match '^(Package_for_|Package_[0-9]+_for_KB|Microsoft-Windows-.*(RollupFix|ServicingStack))' }) {
    $props=Get-ItemProperty $p.PSPath
    $state=[int]$props.CurrentState
    $stateName=switch ($state) { 112 {'installed'} 64 {'install_pending'} 80 {'uninstall_pending'} 96 {'uninstall_pending'} 32 {'staged'} default {('state_' + $state)} }
    $ver=''
    if ($p.PSChildName -match '~([0-9]+\.[0-9]+(\.[0-9]+)*)$') { $ver=$Matches[1] }
    $cbs += [pscustomobject]@{name=$p.PSChildName; version=$ver; state=$stateName; release_type=''; source='cbs'}
  }
}
$channel=''
$au='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
if ((Get-ItemProperty $au -ErrorAction SilentlyContinue).UseWUServer -eq 1) { $channel='WSUS' }
elseif ($k.ServicingBranch) { $channel=[string]$k.ServicingBranch }
$arch=[string]$env:PROCESSOR_ARCHITECTURE
$installType=[string]$k.InstallationType
$binaries=@()
foreach ($rel in @('System32\ntdll.dll','System32\kernel32.dll','System32\kernelbase.dll','System32\winver.exe')) {
  $bp=Join-Path $env:SystemRoot $rel
  if (Test-Path $bp) {
    $vi=(Get-Item $bp).VersionInfo
    $binaries += [pscustomobject]@{name=$rel; file_version=[string]$vi.FileVersion; product_version=[string]$vi.ProductVersion}
  }
}
[pscustomobject]@{
  product=$k.ProductName; display=$k.DisplayVersion; build=$k.CurrentBuild; build_number=$k.CurrentBuildNumber;
  major=$k.CurrentMajorVersionNumber; minor=$k.CurrentMinorVersionNumber; ubr=$k.UBR;
  edition=$k.EditionID; installation_type=$installType; servicing_channel=$channel; architecture=$arch;
  installed_kbs=$kbs; dotnet=$dotnet; pending_reboot=$pending; cbs_packages=$cbs; binary_versions=$binaries
} | ConvertTo-Json -Compress -Depth 5`

// windowsUpdateScript asks the Windows Update Agent what is applicable and missing.
//
// Read-only: CreateUpdateSearcher + Search. Nothing is downloaded, installed or hidden.
const windowsUpdateScript = `$ErrorActionPreference='Stop'
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $out = @()
  foreach ($u in $result.Updates) {
    $kbs = @()
    foreach ($kb in $u.KBArticleIDs) { $kbs += "KB" + $kb }
    $cats = @()
    foreach ($c in $u.Categories) { $cats += $c.Name }
    $out += [pscustomobject]@{
      title=$u.Title; kb_ids=$kbs; msrc_severity=$u.MsrcSeverity;
      classifications=$cats; reboot_behavior=[string]$u.InstallationBehavior.RebootBehavior;
      downloaded=$u.IsDownloaded; support_url=$u.SupportURL
    }
  }
  $hidden = @()
  try {
    $hiddenResult = $searcher.Search("IsInstalled=0 and IsHidden=1 and Type='Software'")
    foreach ($hu in $hiddenResult.Updates) { $hidden += [string]$hu.Title }
  } catch { }
  [pscustomobject]@{ status='ok'; updates=$out; hidden_updates=$hidden } | ConvertTo-Json -Compress -Depth 5
} catch {
  [pscustomobject]@{ status='unavailable'; error=$_.Exception.Message } | ConvertTo-Json -Compress
}`

// windowsDismScript asks DISM for servicing package state. CBS registry is read
// separately as a fast fallback; DISM adds release type and servicing state when
// it is available to the scanner account. Read-only: /Get-Packages only.
const windowsDismScript = `$ErrorActionPreference='SilentlyContinue'
try {
  $out = & dism.exe /online /Get-Packages 2>&1
  $code = $LASTEXITCODE
  $list = @()
  $cur = $null
  foreach ($line in $out) {
    $text = [string]$line
    if ($text -match 'Package Identity\s*:\s*(\S+)') {
      if ($cur) { $list += $cur }
      $cur = [pscustomobject]@{name=$Matches[1]; state=''; release_type=''; version=''; source='dism'}
      if ($Matches[1] -match '~([0-9]+\.[0-9]+(\.[0-9]+)*)$') { $cur.version=$Matches[1] }
    } elseif ($cur -and $text -match 'State\s*:\s*(.+)') {
      $cur.state=$Matches[1].Trim()
    } elseif ($cur -and $text -match 'Release Type\s*:\s*(.+)') {
      $cur.release_type=$Matches[1].Trim()
    }
  }
  if ($cur) { $list += $cur }
  $filtered = @($list | Where-Object { $_.name -match '^(Package_for_|Package_[0-9]+_for_KB|Microsoft-Windows-.*(RollupFix|ServicingStack))' })
  if ($code -eq 0) {
    [pscustomobject]@{ status='ok'; packages=$filtered } | ConvertTo-Json -Compress -Depth 4
  } else {
    [pscustomobject]@{ status='unavailable'; error=('dism exited ' + $code); packages=@() } | ConvertTo-Json -Compress -Depth 4
  }
} catch {
  [pscustomobject]@{ status='unavailable'; error=$_.Exception.Message; packages=@() } | ConvertTo-Json -Compress -Depth 4
}`

// windowsHistoryScript reads supplemental Windows Update history (install and
// uninstall events). It is read-only and bounded to the most recent 200 entries.
const windowsHistoryScript = `$ErrorActionPreference='Stop'
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $total = [int]$searcher.GetTotalHistoryCount()
  $limit = [Math]::Min($total, 200)
  $entries = @()
  if ($limit -gt 0) {
    foreach ($h in $searcher.QueryHistory(0, $limit)) {
      $kbs = @()
      foreach ($m in [regex]::Matches([string]$h.Title, 'KB[0-9]{6,}')) { $kbs += $m.Value }
      $op = 'unknown'
      switch ([int]$h.Operation) { 1 { $op='install' } 2 { $op='uninstall' } }
      $res = 'unknown'
      switch ([int]$h.ResultCode) { 2 { $res='succeeded' } 3 { $res='succeeded_with_errors' } 4 { $res='failed' } 5 { $res='aborted' } }
      $entries += [pscustomobject]@{
        date=$h.Date.ToUniversalTime().ToString('o'); title=[string]$h.Title; kb_ids=$kbs;
        operation=$op; result=$res
      }
    }
  }
  [pscustomobject]@{ status='ok'; entries=$entries } | ConvertTo-Json -Compress -Depth 5
} catch {
  [pscustomobject]@{ status='unavailable'; error=$_.Exception.Message; entries=@() } | ConvertTo-Json -Compress -Depth 5
}`

// windowsAppxScript lists packages installed for the user running the scan.
const windowsAppxScript = `$ErrorActionPreference='SilentlyContinue'
@(Get-AppxPackage | Where-Object { $_.Name -and $_.Version } | ForEach-Object {
  [pscustomobject]@{ name=$_.Name; version=$_.Version; publisher=$_.Publisher; family=$_.PackageFamilyName }
}) | ConvertTo-Json -Compress -Depth 3`

// CollectState implements StateCollector.
func (c *WindowsStateCollector) CollectState(ctx context.Context, opts Options) (model.WindowsState, error) {
	if platform() != "windows" {
		return model.WindowsState{}, fmt.Errorf("%w: windows state collector only runs on Windows", ErrUnavailable)
	}
	state := model.WindowsState{CollectorStatus: map[string]string{}}

	out, err := c.exec(ctx, windowsStateScript)
	if err != nil {
		state.CollectorStatus["identity"] = "failed: " + trimErr(err)
		return state, nil
	}
	var raw struct {
		Product       string                `json:"product"`
		Display       string                `json:"display"`
		Build         string                `json:"build"`
		BuildNumber   string                `json:"build_number"`
		Major         any                   `json:"major"`
		Minor         any                   `json:"minor"`
		UBR           any                   `json:"ubr"`
		Edition       string                `json:"edition"`
		InstallType   string                `json:"installation_type"`
		ServicingChan string                `json:"servicing_channel"`
		Architecture  string                `json:"architecture"`
		Installed     []string              `json:"installed_kbs"`
		DotNet        []string              `json:"dotnet"`
		Pending       []string              `json:"pending_reboot"`
		CBSPackages   []rawServicingPackage `json:"cbs_packages"`
		Binaries      []struct {
			Name           string `json:"name"`
			FileVersion    string `json:"file_version"`
			ProductVersion string `json:"product_version"`
		} `json:"binary_versions"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		state.CollectorStatus["identity"] = "failed: unreadable output"
		return state, nil
	}
	state.Product = strings.TrimSpace(raw.Product)
	state.DisplayVersion = strings.TrimSpace(raw.Display)
	state.Build = windowsBuild(raw.Build, raw.Major, raw.Minor, raw.UBR)
	state.BuildNumber = strings.TrimSpace(raw.BuildNumber)
	if state.BuildNumber == "" {
		state.BuildNumber = strings.TrimSpace(raw.Build)
	}
	state.Edition = strings.TrimSpace(raw.Edition)
	state.InstallationType = strings.TrimSpace(raw.InstallType)
	state.ServicingChannel = strings.TrimSpace(raw.ServicingChan)
	state.Architecture = strings.TrimSpace(raw.Architecture)
	state.Major, _ = strconv.Atoi(jsonNumber(raw.Major))
	state.Minor, _ = strconv.Atoi(jsonNumber(raw.Minor))
	state.UBR, _ = strconv.Atoi(jsonNumber(raw.UBR))
	// The registry calls many Windows 11 machines "Windows 10 Pro"; the build decides. The
	// correction is recorded so the report shows what the registry actually said.
	if corrected, changed := WindowsMarketingName(state.Product, state.Build); changed {
		state.CollectorStatus["identity"] = "ok (registry names this OS " + state.Product + "; build " + state.Build + " is Windows 11)"
		state.Product = corrected
	}
	state.InstalledUpdates = raw.Installed
	state.ServicingPackages = append(state.ServicingPackages, convertServicingPackages(raw.CBSPackages)...)
	if len(state.ServicingPackages) > 0 {
		state.CollectorStatus["cbs"] = fmt.Sprintf("ok (%d servicing packages)", len(state.ServicingPackages))
	} else {
		state.CollectorStatus["cbs"] = "no matching servicing packages reported"
	}
	state.DotNet = raw.DotNet
	state.PendingReasons = raw.Pending
	state.PendingReboot = len(raw.Pending) > 0
	for _, b := range raw.Binaries {
		if strings.TrimSpace(b.Name) == "" {
			continue
		}
		state.BinaryVersions = append(state.BinaryVersions, model.WindowsBinaryVersion{
			Name: strings.TrimSpace(b.Name), FileVersion: strings.TrimSpace(b.FileVersion),
			ProductVersion: strings.TrimSpace(b.ProductVersion),
		})
	}
	if len(state.BinaryVersions) > 0 {
		state.CollectorStatus["binary_versions"] = fmt.Sprintf("ok (%d core binaries)", len(state.BinaryVersions))
	} else {
		state.CollectorStatus["binary_versions"] = "no core binary versions reported"
	}
	state.CollectorStatus["identity"] = "ok"
	if len(state.InstalledUpdates) == 0 {
		state.CollectorStatus["hotfix"] = "no KB updates reported (Get-HotFix returned none; this may be a permission limit)"
	} else {
		state.CollectorStatus["hotfix"] = "ok"
	}

	// Windows Update Agent: the authoritative applicability answer.
	if wua, err := c.exec(ctx, windowsUpdateScript); err == nil {
		var res struct {
			Status  string `json:"status"`
			Error   string `json:"error"`
			Updates []struct {
				Title           string   `json:"title"`
				KBs             []string `json:"kb_ids"`
				Severity        string   `json:"msrc_severity"`
				Classifications []string `json:"classifications"`
				Reboot          string   `json:"reboot_behavior"`
				Downloaded      bool     `json:"downloaded"`
				SupportURL      string   `json:"support_url"`
			} `json:"updates"`
			HiddenUpdates []string `json:"hidden_updates"`
		}
		if err := json.Unmarshal(wua, &res); err == nil && res.Status == "ok" {
			state.WUAStatus = "ok"
			state.HiddenUpdates = append([]string(nil), res.HiddenUpdates...)
			for _, u := range res.Updates {
				state.MissingUpdates = append(state.MissingUpdates, model.WindowsUpdate{
					Title: u.Title, KBs: u.KBs, MsrcSeverity: u.Severity,
					Classification: u.Classifications, RebootBehavior: u.Reboot,
					Downloaded: u.Downloaded, SupportURL: u.SupportURL,
				})
			}
			state.CollectorStatus["windows_update"] = fmt.Sprintf("ok (%d applicable updates, %d hidden excluded)", len(state.MissingUpdates), len(state.HiddenUpdates))
		} else {
			reason := "unavailable"
			if res.Error != "" {
				reason = "unavailable: " + res.Error
			}
			state.WUAStatus = reason
			state.CollectorStatus["windows_update"] = reason
		}
	} else {
		state.WUAStatus = "unavailable: " + trimErr(err)
		state.CollectorStatus["windows_update"] = state.WUAStatus
	}

	// Windows Update history is supplemental: it captures install/uninstall events
	// and helps explain contradictions with Get-HotFix / CBS / DISM.
	if histRaw, err := c.exec(ctx, windowsHistoryScript); err == nil {
		var hist struct {
			Status  string `json:"status"`
			Error   string `json:"error"`
			Entries []struct {
				Date      string   `json:"date"`
				Title     string   `json:"title"`
				KBs       []string `json:"kb_ids"`
				Operation string   `json:"operation"`
				Result    string   `json:"result"`
			} `json:"entries"`
		}
		if json.Unmarshal(histRaw, &hist) == nil && hist.Status == "ok" {
			for _, e := range hist.Entries {
				state.UpdateHistory = append(state.UpdateHistory, model.WindowsUpdateHistory{
					Date: e.Date, Title: e.Title, KBs: e.KBs, Operation: e.Operation, Result: e.Result,
				})
			}
			state.CollectorStatus["wua_history"] = fmt.Sprintf("ok (%d entries)", len(state.UpdateHistory))
		} else {
			reason := "unavailable"
			if hist.Error != "" {
				reason = "unavailable: " + hist.Error
			}
			state.CollectorStatus["wua_history"] = reason
		}
	} else {
		state.CollectorStatus["wua_history"] = "unavailable: " + trimErr(err)
	}

	// DISM supplements CBS with release type and servicing state.
	if dismRaw, err := c.exec(ctx, windowsDismScript); err == nil {
		var dism struct {
			Status   string                `json:"status"`
			Error    string                `json:"error"`
			Packages []rawServicingPackage `json:"packages"`
		}
		if json.Unmarshal(dismRaw, &dism) == nil && dism.Status == "ok" {
			dismPkgs := convertServicingPackages(dism.Packages)
			state.ServicingPackages = mergeServicingPackages(state.ServicingPackages, dismPkgs)
			state.CollectorStatus["dism"] = fmt.Sprintf("ok (%d servicing packages)", len(dismPkgs))
		} else {
			reason := "unavailable"
			if dism.Error != "" {
				reason = "unavailable: " + dism.Error
			}
			state.CollectorStatus["dism"] = reason
		}
	} else {
		state.CollectorStatus["dism"] = "unavailable: " + trimErr(err)
	}

	normalizeWindowsInstalledUpdates(&state)
	return state, nil
}

// rawServicingPackage is the JSON shape shared by CBS and DISM package probes.
type rawServicingPackage struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	State       string `json:"state"`
	ReleaseType string `json:"release_type"`
	Source      string `json:"source"`
}

var kbPattern = regexp.MustCompile(`(?i)KB[0-9]{6,}`)

func convertServicingPackages(in []rawServicingPackage) []model.WindowsServicingPackage {
	out := make([]model.WindowsServicingPackage, 0, len(in))
	seen := map[string]bool{}
	for _, p := range in {
		name := strings.TrimSpace(p.Name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, model.WindowsServicingPackage{
			Name: name, Version: strings.TrimSpace(p.Version), State: strings.TrimSpace(p.State),
			ReleaseType: strings.TrimSpace(p.ReleaseType), Source: strings.TrimSpace(p.Source),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func mergeServicingPackages(cbs, dism []model.WindowsServicingPackage) []model.WindowsServicingPackage {
	byName := map[string]model.WindowsServicingPackage{}
	for _, p := range cbs {
		byName[p.Name] = p
	}
	for _, p := range dism {
		if existing, ok := byName[p.Name]; ok {
			if p.State != "" {
				existing.State = p.State
			}
			if p.ReleaseType != "" {
				existing.ReleaseType = p.ReleaseType
			}
			if p.Version == "" {
				p.Version = existing.Version
			}
			existing.Source = "cbs+dism"
			byName[p.Name] = existing
		} else {
			byName[p.Name] = p
		}
	}
	out := make([]model.WindowsServicingPackage, 0, len(byName))
	for _, p := range byName {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// normalizeWindowsInstalledUpdates merges KB evidence from Get-HotFix, CBS, DISM
// and Windows Update history. Uninstall history events are kept as evidence but
// only successfully installed/active KBs enter InstalledUpdates; the OS build
// remains authoritative for cumulative updates.
func normalizeWindowsInstalledUpdates(state *model.WindowsState) {
	type detailKey struct{ kb, source, state string }
	details := map[detailKey]model.InstalledUpdate{}
	addDetail := func(kb, title, source, st string) {
		kb = strings.ToUpper(strings.TrimSpace(kb))
		if !kbPattern.MatchString(kb) {
			return
		}
		kb = strings.ToUpper(kbPattern.FindString(kb))
		key := detailKey{kb, source, st}
		if _, ok := details[key]; !ok {
			details[key] = model.InstalledUpdate{KB: kb, Title: title, Source: source, State: st}
		}
	}
	// Preserve existing details passed by tests or future collectors.
	for _, d := range state.InstalledUpdateDetails {
		if d.KB != "" {
			addDetail(d.KB, d.Title, firstNonEmpty(d.Source, "registry"), d.State)
		}
	}
	for _, kb := range state.InstalledUpdates {
		addDetail(kb, "", "hotfix", "installed")
	}
	for _, p := range state.ServicingPackages {
		if kb := kbPattern.FindString(p.Name); kb != "" {
			st := p.State
			if st == "" {
				st = "installed"
			}
			addDetail(kb, p.Name, firstNonEmpty(p.Source, "cbs"), st)
		}
	}
	// WU history chronological: last successful operation per KB wins for the
	// history-derived state, but hotfix/CBS entries are kept separately.
	hist := append([]model.WindowsUpdateHistory(nil), state.UpdateHistory...)
	sort.SliceStable(hist, func(i, j int) bool { return hist[i].Date < hist[j].Date })
	finalHistory := map[string]string{}
	for _, h := range hist {
		if h.Result != "succeeded" && h.Result != "succeeded_with_errors" {
			continue
		}
		if h.Operation != "install" && h.Operation != "uninstall" {
			continue
		}
		for _, kb := range h.KBs {
			if !kbPattern.MatchString(kb) {
				continue
			}
			kb = strings.ToUpper(kbPattern.FindString(kb))
			if h.Operation == "install" {
				finalHistory[kb] = "installed"
			} else {
				finalHistory[kb] = "uninstalled"
			}
			addDetail(kb, h.Title, "wua_history", h.Operation+"_"+h.Result)
		}
	}
	state.InstalledUpdateDetails = make([]model.InstalledUpdate, 0, len(details))
	for _, d := range details {
		state.InstalledUpdateDetails = append(state.InstalledUpdateDetails, d)
	}
	sort.Slice(state.InstalledUpdateDetails, func(i, j int) bool {
		a, b := state.InstalledUpdateDetails[i], state.InstalledUpdateDetails[j]
		if a.KB != b.KB {
			return a.KB < b.KB
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.State < b.State
	})
	// Union active KBs from HotFix and CBS/DISM evidence only.
	active := map[string]bool{}
	for _, kb := range state.InstalledUpdates {
		if k := strings.ToUpper(kbPattern.FindString(kb)); k != "" {
			active[k] = true
		}
	}
	for _, d := range state.InstalledUpdateDetails {
		// WUA history is supplemental evidence: it can be stale and must not
		// mask a KB that WUA currently reports as missing. Active installed KBs
		// come from Get-HotFix and active CBS/DISM package evidence.
		if d.Source == "wua_history" {
			continue
		}
		if d.State == "uninstalled" || d.State == "uninstall_pending" {
			continue
		}
		active[d.KB] = true
	}
	state.InstalledUpdates = state.InstalledUpdates[:0]
	for kb := range active {
		state.InstalledUpdates = append(state.InstalledUpdates, kb)
	}
	sort.Strings(state.InstalledUpdates)
	_ = finalHistory
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Collect returns MSIX/Store packages, which the registry collector cannot see.
func (c *WindowsStateCollector) Collect(ctx context.Context, opts Options) ([]model.Package, error) {
	if platform() != "windows" {
		return nil, fmt.Errorf("%w: windows appx collector only runs on Windows", ErrUnavailable)
	}
	out, err := c.exec(ctx, windowsAppxScript)
	if err != nil {
		return nil, fmt.Errorf("%w: appx query failed: %v", ErrUnavailable, err)
	}
	return parseAppxPackages(out), nil
}

type appxPackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
	Family    string `json:"family"`
}

func parseAppxPackages(raw []byte) []model.Package {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return nil
	}
	var list []appxPackage
	if err := json.Unmarshal(raw, &list); err != nil {
		var single appxPackage
		if err2 := json.Unmarshal(raw, &single); err2 != nil {
			return nil
		}
		list = []appxPackage{single}
	}
	out := make([]model.Package, 0, len(list))
	for _, p := range list {
		if p.Name == "" || p.Version == "" {
			continue
		}
		// Package names look like Microsoft.WindowsCalculator_11.2210.0.0_x64__8wekyb3d8bbwe;
		// the readable product is the first segment before the version.
		name := p.Name
		if i := strings.Index(name, "_"); i > 0 {
			name = name[:i]
		}
		out = append(out, model.Package{
			Name: name, Version: p.Version, Ecosystem: model.EcosystemWindows,
			Source: model.OriginAppx, Manager: "appx", Vendor: p.Publisher, Origin: p.Family,
		})
	}
	return out
}

// windowsBuild composes major.minor.build.UBR from the registry values.
func windowsBuild(build string, major, minor, ubr any) string {
	build = strings.TrimSpace(build)
	if build == "" {
		return ""
	}
	maj, min := jsonNumber(major), jsonNumber(minor)
	if maj != "" && min != "" {
		build = maj + "." + min + "." + build
	}
	if u := jsonNumber(ubr); u != "" {
		build += "." + u
	}
	return build
}

func jsonNumber(v any) string {
	switch n := v.(type) {
	case float64:
		return fmt.Sprintf("%d", int(n))
	case string:
		return strings.TrimSpace(n)
	}
	return ""
}

func trimErr(err error) string {
	s := strings.TrimSpace(err.Error())
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return strings.ReplaceAll(s, "\n", " ")
}
