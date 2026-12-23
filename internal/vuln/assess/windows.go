package assess

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/msrc"
)

// Windows assessment: independent, evidence-based correlation.
//
// Three sources are evaluated and combined:
//
//	A. OS build/UBR against Microsoft CVRF FixedBuild thresholds (works without WUA,
//	   without Windows Update connectivity, and on disconnected hosts with cached data).
//	B. Installed update inventory (Get-HotFix / CBS / DISM / WUA history) as
//	   supporting evidence and diagnostics; the installed build remains authoritative
//	   for cumulative updates.
//	C. Windows Update Agent applicable-missing updates, correlated to CVEs and then
//	   cross-checked against the build verdict so a missing historical KB already
//	   superseded by a newer cumulative update does not become a false positive.
//
// A successful WUA query with zero missing updates is supporting evidence, never
// proof by itself. Missing, stale or contradictory evidence is reported explicitly
// and prevents a clean-scope verdict from resolving prior findings.

// WindowsResult is what Windows correlation contributed.
type WindowsResult struct {
	Findings []model.Finding
	// Notes are what the assessment positively established, such as "the build is
	// at or above every matched fixed build in the advisory window". They are not
	// limitations: a patched host must not be described as incompletely assessed.
	Notes []string
	// Limitations explain what was not assessed, or could not be decided. They belong in
	// the report's coverage limitations, never in its errors: an error makes the whole
	// assessment look broken, which is how a current Windows endpoint ended up reported as
	// "incomplete".
	Limitations []string
	// Indeterminate counts items that could not be decided (kept visible, never dropped).
	Indeterminate int
	// Diagnostics explains build, update and advisory evidence and exclusion reasons.
	Diagnostics *model.WindowsDiagnostics
	// Completeness reports each Windows evidence scope independently.
	Completeness map[model.EvidenceScope]model.ScopeCompleteness
}

// WindowsAssessor correlates a Windows inventory against Microsoft advisories.
type WindowsAssessor struct {
	DB  *sql.DB
	Now func() time.Time
}

const advisoryStaleAfter = 35 * 24 * time.Hour

type buildDecision struct {
	Patched       bool
	RequiredBuild string
	KB            string
	FixedBuild    string
}

// Assess produces findings for the endpoint.
func (w *WindowsAssessor) Assess(ctx context.Context, inv model.Inventory, host string) (WindowsResult, error) {
	res := WindowsResult{Completeness: map[model.EvidenceScope]model.ScopeCompleteness{}}
	now := time.Now().UTC()
	if w.Now != nil {
		now = w.Now().UTC()
	}
	diag := &model.WindowsDiagnostics{AssessedAt: now}
	res.Diagnostics = diag
	if inv.Windows == nil {
		res.Limitations = []string{
			"the endpoint did not report Windows servicing data, so Windows update findings were not produced",
		}
		reason := "the endpoint did not report Windows servicing data"
		for _, scope := range []model.EvidenceScope{model.EvidenceScopeWindowsBuild, model.EvidenceScopeWindowsUpdates} {
			res.Completeness[scope] = model.ScopeCompleteness{Complete: false, Reasons: []string{reason}}
		}
		return res, nil
	}
	ws := inv.Windows

	product := firstNonEmpty(ws.Product, inv.Asset.OS, "Windows")
	release := firstNonEmpty(ws.DisplayVersion, inv.Asset.OSVersion)
	arch := firstNonEmpty(ws.Architecture, inv.Asset.Arch)
	edition := strings.TrimSpace(ws.Edition)
	diag.Product = product
	diag.Edition = edition
	diag.DisplayVersion = release
	diag.Architecture = arch
	diag.InstallationType = strings.TrimSpace(ws.InstallationType)
	diag.ServicingChannel = strings.TrimSpace(ws.ServicingChannel)
	diag.WUAStatus = strings.TrimSpace(ws.WUAStatus)
	diag.CollectorStatus = copyStatusMap(ws.CollectorStatus)
	diag.MissingUpdateCount = len(ws.MissingUpdates)
	diag.HiddenUpdateCount = len(ws.HiddenUpdates)
	diag.PendingReboot = ws.PendingReboot
	diag.PendingReasons = append([]string(nil), ws.PendingReasons...)
	diag.OfflineCatalogUsed = ws.OfflineCatalogUsed
	if ws.OfflineCatalogUsed {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"Windows Update applicability came from the offline catalog %s rather than a live Windows Update Agent query",
			firstNonEmpty(ws.OfflineCatalogPath, "(configured)")))
	}
	if diag.HiddenUpdateCount > 0 {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"%d hidden Windows update(s) were excluded from Windows Update Agent applicability results; hidden updates are not reported as missing",
			diag.HiddenUpdateCount))
	}

	installed, sources := normalizeInstalledUpdates(ws)
	diag.InstalledUpdateCount = len(installed)
	diag.InstalledUpdateSources = sources

	// Support lifecycle is advisory context: it never suppresses detection.
	diag.SupportStatus, diag.SupportNotes = windowsSupportStatus(product, release, edition, now)
	if diag.SupportStatus == "end_of_servicing" {
		res.Limitations = append(res.Limitations, strings.Join(diag.SupportNotes, "; "))
	}

	buildReasons := []string{}
	wuaReasons := []string{}
	addBuildReason := func(reason string) {
		reason = strings.TrimSpace(reason)
		if reason != "" && !containsString(buildReasons, reason) {
			buildReasons = append(buildReasons, reason)
		}
	}
	addWUAReason := func(reason string) {
		reason = strings.TrimSpace(reason)
		if reason != "" && !containsString(wuaReasons, reason) {
			wuaReasons = append(wuaReasons, reason)
		}
	}

	// ---------------------------------------------------------------- build identity
	buildRaw := ws.EffectiveBuild()
	diag.FullBuild = buildRaw
	build, buildErr := model.ParseWindowsBuild(buildRaw)
	if buildErr == nil {
		diag.BuildValid = true
		diag.Major = build.Major
		diag.Minor = build.Minor
		diag.BuildNumber = fmt.Sprintf("%d", build.Build)
		diag.UBR = build.Revision
	} else {
		msg := fmt.Sprintf("the Windows build number is unknown or malformed (%s); build-level update correlation could not run", buildErr.Error())
		res.Limitations = append(res.Limitations, msg)
		addBuildReason(msg)
	}
	// Per-binary verification: when the agent reports core OS binary file
	// versions, compare their build branch against the registry build. A core
	// binary from another build branch indicates mixed OS files or a partially
	// applied update; it is explicit in diagnostics and makes build evidence
	// incomplete. Component revisions are serviced independently and are not
	// required to match the OS UBR.
	if buildErr == nil && len(ws.BinaryVersions) > 0 {
		mismatches := binaryVersionMismatches(ws.BinaryVersions, build)
		if len(mismatches) > 0 {
			diag.PartialInstallDetected = true
			diag.BinaryVersionMismatches = append([]string(nil), mismatches...)
			for _, mm := range mismatches {
				msg := "partial-install check: " + mm
				res.Limitations = append(res.Limitations, msg)
				addBuildReason(msg)
			}
		}
	}

	// A missing release label must not turn into "match every branch and take
	// the lowest fixed build" — that lets a 24H2 host look patched by a 23H2
	// fix. Derive the branch from the installed build when possible; if that
	// is impossible, refuse to issue build-level patched verdicts.
	ambiguousRelease := false
	if msrc.IsClientWindowsProduct(product) && strings.TrimSpace(release) == "" {
		if buildErr == nil {
			if derived := msrc.ReleaseFromBuild(build.Build); derived != "" {
				release = derived
				diag.DisplayVersion = release
			}
		}
		if strings.TrimSpace(release) == "" {
			ambiguousRelease = true
			msg := "the Windows release is unknown and the build number does not identify a branch; Microsoft fixes cannot be scoped, so no build-level patched verdicts were issued"
			res.Limitations = append(res.Limitations, msg)
			diag.Warnings = append(diag.Warnings, msg)
			addBuildReason(msg)
		}
	}

	// ---------------------------------------------------------------- advisory data
	msrcCount := 0
	hasSync := false
	syncFresh := false
	if w.DB != nil {
		if n, err := msrc.AdvisoryCount(ctx, w.DB); err == nil {
			msrcCount = n
		}
		if cov, err := msrc.Coverage(ctx, w.DB); err == nil {
			diag.AdvisoryDocuments = cov.Documents
			diag.AdvisoryOldest = cov.OldestDocument
			diag.AdvisoryNewest = cov.NewestDocument
			diag.FixedBuildFixes = cov.FixedBuildRows
		}
		if st, ok := msrc.LastSync(w.DB); ok {
			hasSync = true
			synced := st.SyncedAt.UTC()
			diag.AdvisorySyncedAt = &synced
			age := now.Sub(synced)
			switch {
			case age > advisoryStaleAfter:
				diag.AdvisoryFreshness = "stale"
			default:
				diag.AdvisoryFreshness = "fresh"
				syncFresh = true
			}
			if strings.TrimSpace(st.Error) != "" {
				diag.AdvisoryFreshness = "error"
				syncFresh = false
				addBuildReason("the last Microsoft advisory sync recorded an error: " + st.Error)
			}
			failedDocs := 0
			for _, skipped := range st.Skipped {
				if strings.Contains(skipped, "(failed:") {
					failedDocs++
				}
			}
			if failedDocs > 0 {
				diag.AdvisoryFreshness = "partial"
				syncFresh = false
				addBuildReason(fmt.Sprintf("the last Microsoft advisory sync skipped %d document(s) after download/parse failure; advisory coverage is partial", failedDocs))
			}
		} else {
			diag.AdvisoryFreshness = "missing"
		}
	} else {
		diag.AdvisoryFreshness = "unavailable"
	}

	if w.DB == nil {
		msg := "Microsoft advisory data is unavailable on this host; Windows build-level update findings were skipped"
		res.Limitations = append(res.Limitations, msg)
		addBuildReason(msg)
		addWUAReason("Microsoft advisory data is unavailable; Windows Update evidence could not be mapped to CVEs")
	} else {
		if msrcCount == 0 {
			msg := "Microsoft advisory data has not been imported (run `clanker-guard-agent feeds update --with-msrc`); " +
				"applicable updates and builds are known but their CVEs are not"
			res.Limitations = append(res.Limitations, msg)
			addBuildReason(msg)
			addWUAReason("Microsoft advisory data has not been imported; Windows Update evidence could not be mapped to CVEs")
		} else {
			if !hasSync {
				msg := "Microsoft advisory sync metadata is missing, so freshness of the stored advisories is unknown"
				res.Limitations = append(res.Limitations, msg)
				addBuildReason(msg)
			} else if !syncFresh {
				msg := "Microsoft advisory data is stale (more than 35 days old); build-level findings use the cached data, but absences are not treated as resolved"
				res.Limitations = append(res.Limitations, msg)
				addBuildReason(msg)
			}
			if diag.FixedBuildFixes == 0 {
				msg := "Microsoft advisory data has no fixed-build metadata; build-level correlation is unavailable until advisories are refreshed"
				res.Limitations = append(res.Limitations, msg)
				addBuildReason(msg)
			}
		}
	}

	// ---------------------------------------------------------------- product match
	match, matchNotes := msrc.WindowsProductMatch(product, release, arch)
	for _, note := range matchNotes {
		res.Limitations = append(res.Limitations, note)
		addBuildReason(note)
	}
	if match == nil {
		match = func(string) bool { return false }
	}

	// ---------------------------------------------------------------- A: build analysis
	findingsByCVE := map[string]model.Finding{}
	buildDecisions := map[string]buildDecision{}
	excludedSeen := map[string]bool{}
	addExclusion := func(ex model.WindowsCVEExclusion) {
		if ex.CVE == "" {
			return
		}
		diag.Excluded = append(diag.Excluded, ex)
		if !excludedSeen[ex.CVE] {
			excludedSeen[ex.CVE] = true
			diag.CVEsExcluded++
		}
	}

	if buildErr == nil && w.DB != nil && msrcCount > 0 && !ambiguousRelease {
		fixes, err := msrc.FixesForProduct(ctx, w.DB, match)
		if err != nil {
			return res, fmt.Errorf("read Microsoft fixes: %w", err)
		}
		groups := map[string][]msrc.CVEForKB{}
		for _, f := range fixes {
			groups[f.CVE] = append(groups[f.CVE], f)
		}
		if len(groups) == 0 {
			msg := fmt.Sprintf("no Microsoft security advisory fix in the imported window matched %q %s (%s); the OS may be outside the advisory window or unsupported",
				product, release, arch)
			res.Limitations = append(res.Limitations, msg)
			addBuildReason(msg)
		}
		validCVEs := 0
		cveIDs := make([]string, 0, len(groups))
		for cve := range groups {
			cveIDs = append(cveIDs, cve)
		}
		sort.Strings(cveIDs)
		for _, cve := range cveIDs {
			fixesForCVE := groups[cve]
			valid := make([]msrc.CVEForKB, 0, len(fixesForCVE))
			branchMismatch := 0
			var mismatchDetail string
			for _, f := range fixesForCVE {
				fb, err := model.ParseWindowsBuild(f.FixedBuild)
				if err != nil {
					continue
				}
				// Never compare builds across product branches. A fixed build
				// from 23H2 (22631.x) must not satisfy a 24H2 (26100.x) host.
				if fb.Major != build.Major || fb.Minor != build.Minor || fb.Build != build.Build {
					branchMismatch++
					if mismatchDetail == "" {
						mismatchDetail = fmt.Sprintf("installed build %s, advisory fix %s", build.String(), fb.String())
					}
					continue
				}
				valid = append(valid, f)
			}
			if len(valid) == 0 {
				if branchMismatch > 0 {
					addExclusion(model.WindowsCVEExclusion{
						CVE: cve, Status: "not_applicable", Method: "windows_build",
						Reason: "advisory fixes target another Windows build branch (" + mismatchDetail + ")",
						KB:     firstFixKB(fixesForCVE), Document: firstFixDocument(fixesForCVE),
					})
					continue
				}
				// The fix exists but carries no usable build threshold. Do not translate
				// an incomplete advisory into a vulnerability or a silent pass.
				diag.UncertainAssessments++
				addExclusion(model.WindowsCVEExclusion{
					CVE: cve, Status: "uncertain", Method: "windows_build",
					Reason: "Microsoft advisory fix has no usable FixedBuild threshold",
					KB:     firstFixKB(fixesForCVE), Document: firstFixDocument(fixesForCVE),
				})
				continue
			}
			validCVEs++
			diag.CVEsEvaluated++
			sort.SliceStable(valid, func(i, j int) bool {
				bi, _ := model.ParseWindowsBuild(valid[i].FixedBuild)
				bj, _ := model.ParseWindowsBuild(valid[j].FixedBuild)
				if c := bi.Compare(bj); c != 0 {
					return c < 0
				}
				if valid[i].KB != valid[j].KB {
					return valid[i].KB < valid[j].KB
				}
				return valid[i].Document < valid[j].Document
			})
			minFix := valid[0]
			minBuild, _ := model.ParseWindowsBuild(minFix.FixedBuild)
			decision := buildDecision{
				Patched:       build.AtLeast(minBuild),
				RequiredBuild: minBuild.String(),
				KB:            minFix.KB,
				FixedBuild:    minBuild.String(),
			}
			buildDecisions[cve] = decision
			if decision.Patched {
				addExclusion(model.WindowsCVEExclusion{
					CVE: cve, Status: "patched", Method: "windows_build",
					Reason: fmt.Sprintf("installed build %s is at or above fixed build %s (%s)",
						build.String(), minBuild.String(), minFix.KB),
					FixedBuild: minBuild.String(), KB: minFix.KB, Document: minFix.Document,
				})
				continue
			}
			f := buildWindowsFinding(host, product, release, arch, build, installed, valid, minFix, minBuild, ws, diag.AdvisoryFreshness, now)
			findingsByCVE[cve] = f
		}
		if validCVEs == 0 && len(groups) > 0 {
			msg := "Microsoft advisory data matched this OS but contained no usable fixed-build thresholds; build-level correlation found nothing to rely on"
			res.Limitations = append(res.Limitations, msg)
			addBuildReason(msg)
		} else if validCVEs > 0 {
			diag.BuildConfidence = "high"
			if !syncFresh {
				diag.BuildConfidence = "medium"
			}
		}
	}

	// ---------------------------------------------------------------- C: WUA analysis
	securityMissing := 0
	supersededWUAClaims := 0
	if !strings.EqualFold(strings.TrimSpace(ws.WUAStatus), "ok") {
		reason := strings.TrimSpace(ws.WUAStatus)
		if reason == "" {
			reason = "not reported"
		}
		msg := fmt.Sprintf("the Windows Update Agent did not run (%s); missing security updates were NOT assessed on this "+
			"endpoint, so a clean result here does not mean the host is patched", reason)
		res.Limitations = append(res.Limitations, msg)
		addWUAReason(msg)
	} else {
		installedSet := map[string]bool{}
		for _, kb := range installed {
			installedSet[msrc.NormalizeKB(kb)] = true
		}
		seenWUACVE := map[string]bool{}
		for _, u := range ws.MissingUpdates {
			// Only security updates become findings. A feature update or driver is not a
			// vulnerability, and treating it as one would bury the real work.
			if !u.IsSecurityUpdate() {
				continue
			}
			kbs := []string{}
			for _, kb := range u.KBs {
				if n := msrc.NormalizeKB(kb); n != "" && !installedSet[n] {
					kbs = append(kbs, n)
				}
			}
			if len(kbs) == 0 {
				continue
			}
			securityMissing++
			for _, kb := range kbs {
				if w.DB == nil {
					continue
				}
				cves, err := msrc.KBsForProduct(ctx, w.DB, kb, match)
				if err != nil {
					return res, fmt.Errorf("read Microsoft fixes for %s: %w", kb, err)
				}
				if len(cves) == 0 {
					// The update is applicable but the advisory mapping does not name this
					// product: keep it as an indeterminate record rather than inventing a CVE.
					res.Indeterminate++
					res.Limitations = append(res.Limitations, fmt.Sprintf(
						"%s (%s) is applicable and not installed, but no advisory in the imported data maps it to a CVE for %q; "+
							"the update itself is still missing", kb, u.Title, product))
					continue
				}
				for _, c := range cves {
					if seenWUACVE[c.CVE+"/"+kb] {
						continue
					}
					seenWUACVE[c.CVE+"/"+kb] = true
					if decision, ok := buildDecisions[c.CVE]; ok && decision.Patched {
						// WUA reports an old KB missing, but the installed build already
						// contains its fix (superseded by a newer cumulative update).
						addExclusion(model.WindowsCVEExclusion{
							CVE: c.CVE, Status: "superseded", Method: "windows_update",
							Reason: fmt.Sprintf("Windows Update Agent reports %s missing, but installed build %s already includes its fix (fixed build %s)",
								kb, build.String(), decision.FixedBuild),
							FixedBuild: decision.FixedBuild, KB: kb, Document: c.Document,
						})
						supersededWUAClaims++
						continue
					}
					if existing, ok := findingsByCVE[c.CVE]; ok {
						findingsByCVE[c.CVE] = mergeWindowsFinding(existing, windowsFinding(host, ws, u, kb, c, now))
						continue
					}
					findingsByCVE[c.CVE] = windowsFinding(host, ws, u, kb, c, now)
				}
			}
		}
	}

	// ---------------------------------------------------------------- merge & diagnostics
	diag.DuplicateEvidence = 0
	diag.BuildFindings = 0
	diag.WUAFindings = 0
	cves := make([]string, 0, len(findingsByCVE))
	for cve := range findingsByCVE {
		cves = append(cves, cve)
	}
	sort.Strings(cves)
	for _, cve := range cves {
		f := findingsByCVE[cve]
		if hasDetectionMethod(f.DetectionMethod, "windows_build") {
			diag.BuildFindings++
		}
		if hasDetectionMethod(f.DetectionMethod, "windows_update") {
			diag.WUAFindings++
		}
		if hasDetectionMethod(f.DetectionMethod, "windows_build") && hasDetectionMethod(f.DetectionMethod, "windows_update") {
			diag.DuplicateEvidence++
		}
		res.Findings = append(res.Findings, f)
	}
	diag.ConfirmedVulnerable = len(res.Findings)

	// ---------------------------------------------------------------- positive notes
	// The clean WUA note is only positive evidence when build identity and
	// advisory coverage were not uncertain. Missing fixed-build metadata is
	// reported as a build-scope limitation but does not by itself make WUA's
	// "no missing updates" answer overclaim; malformed builds, uncertain build
	// verdicts, stale/partial advisories and product mismatch do.
	buildAnalysisComplete := diag.BuildValid && diag.UncertainAssessments == 0
	for _, reason := range buildReasons {
		if !strings.Contains(reason, "has no fixed-build metadata") {
			buildAnalysisComplete = false
		}
	}
	if msrcCount > 0 && len(res.Findings) == 0 {
		// A clean WUA statement is only a positive note when build analysis was
		// complete, no hidden updates were excluded, and no uncertain build
		// verdicts remain; otherwise silence/limitations carry the uncertainty.
		if strings.EqualFold(strings.TrimSpace(ws.WUAStatus), "ok") && securityMissing == 0 && buildAnalysisComplete && diag.HiddenUpdateCount == 0 {
			res.Notes = append(res.Notes, fmt.Sprintf(
				"Windows Update Agent reports no missing security updates on this host: %s %s, build %s, "+
					"%d installed updates checked against %d Microsoft advisories. This assessment found no "+
					"applicable Windows vulnerability at this patch level.",
				firstNonEmpty(ws.Product, "Windows"), firstNonEmpty(ws.DisplayVersion, ""), ws.Build,
				len(installed), msrcCount))
		}
		if diag.CVEsEvaluated > 0 && buildAnalysisComplete && diag.FixedBuildFixes > 0 {
			res.Notes = append(res.Notes, fmt.Sprintf(
				"Windows build correlation checked installed build %s against %d Microsoft fixed-build fixes covering %d CVEs; no applicable CVE was fixed above this build.",
				build.String(), diag.FixedBuildFixes, diag.CVEsEvaluated))
		}
	}
	// Windows applications are assessed by the application correlation engine
	// (NVD/CPE), which reports its own coverage. Note how many applications
	// were inventoried here so the two assessments can be compared.
	res.Notes = append(res.Notes, fmt.Sprintf(
		"%d installed application(s) inventoried for application-level vulnerability assessment", len(inv.Packages)))

	// A host with a pending reboot has not finished applying what it has: say so, so a
	// "patched" reading is not trusted until the reboot happens.
	if ws.PendingReboot {
		detail := pendingDetail(ws.PendingReasons)
		res.Limitations = append(res.Limitations,
			"this host has a pending reboot"+detail+
				"; updates already staged may not be in effect until it restarts")
	}

	// Known coverage limitations appear in every Windows assessment's report,
	// not only in documentation, so absence of a finding cannot be mistaken for
	// complete coverage.
	res.Limitations = append(res.Limitations,
		"Windows Update history is bounded to the most recent 200 entries and is supplemental to build/UBR and WUA evidence",
		"non-OS Windows updates (such as .NET Framework, drivers and Defender definitions) are not mapped to OS fixed builds and are reported as indeterminate when listed as missing",
		"per-binary verification checks core OS binaries only when the agent reports their file versions; other binaries are not inspected")
	if !ws.OfflineCatalogUsed {
		res.Limitations = append(res.Limitations,
			"offline wsusscn2.cab catalog applicability was not used for this assessment; offline mode relies on cached Microsoft advisories plus endpoint build/update evidence")
	}
	if len(ws.BinaryVersions) == 0 {
		res.Limitations = append(res.Limitations,
			"the agent did not report core OS binary file versions; a partially installed update with stale binaries may not be flagged separately")
	}

	// ---------------------------------------------------------------- completeness
	buildComplete := len(buildReasons) == 0
	res.Completeness[model.EvidenceScopeWindowsBuild] = model.ScopeCompleteness{
		Complete: buildComplete, Reasons: append([]string(nil), buildReasons...),
	}
	wuaComplete := len(wuaReasons) == 0
	res.Completeness[model.EvidenceScopeWindowsUpdates] = model.ScopeCompleteness{
		Complete: wuaComplete, Reasons: append([]string(nil), wuaReasons...),
	}
	if len(diag.Excluded) > 0 {
		sort.SliceStable(diag.Excluded, func(i, j int) bool {
			if diag.Excluded[i].CVE != diag.Excluded[j].CVE {
				return diag.Excluded[i].CVE < diag.Excluded[j].CVE
			}
			if diag.Excluded[i].Method != diag.Excluded[j].Method {
				return diag.Excluded[i].Method < diag.Excluded[j].Method
			}
			return diag.Excluded[i].Status < diag.Excluded[j].Status
		})
	}
	// Record source disagreements explicitly and state the precedence rule:
	// installed build + Microsoft FixedBuild thresholds are authoritative for
	// cumulative security updates; WUA is supporting applicability evidence.
	if strings.EqualFold(strings.TrimSpace(ws.WUAStatus), "ok") && diag.BuildFindings > 0 && securityMissing == 0 {
		diag.Warnings = append(diag.Warnings, fmt.Sprintf(
			"Windows Update Agent reported no missing security updates, but build analysis found %d CVE(s) fixed above installed build %s; build evidence takes precedence",
			diag.BuildFindings, build.String()))
	}
	if supersededWUAClaims > 0 {
		diag.Warnings = append(diag.Warnings, fmt.Sprintf(
			"Windows Update Agent reported missing update evidence that installed build %s already supersedes (%d CVE/KB claim(s)); those claims were excluded",
			build.String(), supersededWUAClaims))
	}
	if strings.EqualFold(strings.TrimSpace(ws.WUAStatus), "unavailable") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(ws.WUAStatus)), "unavailable:") {
		// WUA limitation already recorded; explicit warning keeps diagnostics indexable.
		diag.Warnings = append(diag.Warnings, "Windows Update Agent was unavailable; detection relies on build/installed-update and Microsoft advisory correlation")
	}
	diag.Warnings = append(diag.Warnings, buildReasons...)
	diag.Warnings = append(diag.Warnings, wuaReasons...)
	return res, nil
}

// buildWindowsFinding creates a finding whose deciding evidence is the installed
// OS build versus Microsoft's CVRF FixedBuild threshold.
func buildWindowsFinding(host, product, release, arch string, build model.WindowsBuild,
	installed []string, valid []msrc.CVEForKB, primary msrc.CVEForKB,
	minBuild model.WindowsBuild, ws *model.WindowsState, freshness string, now time.Time) model.Finding {
	sev := normalizeWindowsSeverity(primary.Severity)
	evidence := []model.Evidence{
		{Kind: "windows_build", Source: "registry", Detail: fmt.Sprintf(
			"%s %s (%s), full build %s (build %d, UBR %d)", product, release, arch, build.String(), build.Build, build.Revision)},
		{Kind: "fixed_build", Source: "Microsoft Security Update Guide", Detail: fmt.Sprintf(
			"Microsoft lists fixed build %s for %s in %s", minBuild.String(), primary.Product, primary.Document)},
		{Kind: "installed_build", Source: "registry", Detail: fmt.Sprintf(
			"%s %s, build %s", product, release, build.String())},
	}
	if len(installed) > 0 {
		evidence = append(evidence, model.Evidence{Kind: "installed_updates", Source: "endpoint inventory",
			Detail: "installed updates: " + strings.Join(installed, ", ")})
	}
	kbs := uniqueKBs(valid)
	if len(kbs) > 0 {
		evidence = append(evidence, model.Evidence{Kind: "applicable_update", Source: "Microsoft Security Update Guide",
			Detail: "fixing update(s): " + strings.Join(kbs, ", ")})
	}
	var supersedes []string
	for _, f := range valid {
		for _, s := range f.Supersedes {
			if s != "" && !containsString(supersedes, s) {
				supersedes = append(supersedes, s)
			}
		}
	}
	if len(supersedes) > 0 {
		sort.Strings(supersedes)
		evidence = append(evidence, model.Evidence{Kind: "supersedence", Source: "Microsoft Security Update Guide",
			Detail: "supersedes: " + strings.Join(supersedes, ", ")})
	}
	if primary.URL != "" {
		evidence = append(evidence, model.Evidence{Kind: "advisory", Source: "Microsoft Security Update Guide",
			Detail: firstNonEmpty(primary.Title, "security update"), URL: primary.URL})
	}
	remediation := fmt.Sprintf("Install %s from Windows Update (or the Microsoft Update Catalog; fixed build %s), or the latest cumulative security update for %s %s.",
		primary.KB, minBuild.String(), product, release)
	if strings.EqualFold(primary.RestartRequired, "Yes") || strings.EqualFold(primary.RestartRequired, "true") {
		remediation += " A restart is required for the update to take effect."
	}
	confidence := model.ConfidenceHigh
	explanation := fmt.Sprintf(
		"Installed Windows build %s is below the fixed build %s published by Microsoft for %s in %s (%s). The operating system's own build and UBR identify this host as unpatched for %s.",
		build.String(), minBuild.String(), primary.Product, primary.Document, primary.KB, primary.CVE)
	if freshness != "fresh" {
		confidence = model.ConfidenceMedium
		explanation += " Advisory data freshness is " + firstNonEmpty(freshness, "unknown") + "; the finding uses the cached Microsoft advisory record."
	}
	f := model.Finding{
		FindingID:        "WIN-BUILD-" + strings.ToUpper(primary.KB) + "-" + primary.CVE,
		Asset:            host,
		Product:          product,
		InstalledVersion: firstNonEmpty(ws.Build, ws.EffectiveBuild(), build.String()),
		Ecosystem:        "Windows",
		VulnerabilityID:  primary.CVE,
		Source:           "Microsoft Security Update Guide",
		Affected:         model.ApplicabilityConfirmed,
		ValidationStatus: model.ValidationVersion,
		Confidence:       confidence,
		Severity:         sev,
		CVSS:             cvssPtr(primary.CVSS),
		Evidence:         evidence,
		FixedVersion:     primary.KB,
		Remediation:      remediation,
		Explanation:      explanation,
		DetectionMethod:  "windows_build",
		IdentityKey:      "windows-os",
		DetectedOS:       strings.TrimSpace(product + " " + release + " " + arch),
		RequiredBuild:    minBuild.String(),
		InstalledUpdates: append([]string(nil), installed...),
		Supersedes:       append([]string(nil), supersedes...),
		AdvisoryID:       primary.KB,
		LastChecked:      &now,
	}
	return f
}

// windowsFinding turns one (missing update, CVE) pair into a WUA-backed finding.
func windowsFinding(host string, ws *model.WindowsState, u model.WindowsUpdate, kb string, c msrc.CVEForKB, now time.Time) model.Finding {
	sev := strings.ToLower(strings.TrimSpace(c.Severity))
	if sev == "" {
		sev = strings.ToLower(strings.TrimSpace(u.MsrcSeverity))
	}
	sev = normalizeWindowsSeverity(sev)

	evidence := []model.Evidence{
		{Kind: "windows_update", Source: "Windows Update Agent",
			Detail: fmt.Sprintf("%s is applicable to this host and not installed (Windows Update Agent search)", kb)},
		{Kind: "installed_build", Source: "registry",
			Detail: fmt.Sprintf("%s %s, build %s", ws.Product, ws.DisplayVersion, ws.Build)},
	}
	if u.Title != "" {
		evidence = append(evidence, model.Evidence{Kind: "update_title", Source: "Windows Update Agent", Detail: u.Title})
	}
	if u.MsrcSeverity != "" {
		evidence = append(evidence, model.Evidence{Kind: "vendor_severity", Source: "Microsoft", Detail: u.MsrcSeverity})
	}
	if c.URL != "" {
		evidence = append(evidence, model.Evidence{Kind: "advisory", Source: "Microsoft Security Update Guide",
			Detail: c.Title, URL: c.URL})
	}
	if strings.TrimSpace(c.FixedBuild) != "" {
		evidence = append(evidence, model.Evidence{Kind: "fixed_build", Source: "Microsoft Security Update Guide",
			Detail: "fixed build " + c.FixedBuild + " in " + c.Document})
	}

	remediation := fmt.Sprintf("Install %s from Windows Update (or the Microsoft Update Catalog). "+
		"Cumulative updates supersede earlier ones: installing the newest applicable cumulative update for this "+
		"release addresses this and any superseded fixes.", kb)
	if needsReboot(u) {
		remediation += " A restart is required for the update to take effect."
	}
	checked := now
	f := model.Finding{
		FindingID:        "WIN-" + strings.ToLower(strings.ReplaceAll(kb, "KB", "")) + "-" + c.CVE,
		Asset:            host,
		Product:          firstNonEmpty(ws.Product, "Windows"),
		InstalledVersion: firstNonEmpty(ws.Build, ws.EffectiveBuild()),
		Ecosystem:        "Windows",
		VulnerabilityID:  c.CVE,
		Source:           "Microsoft Security Update Guide",
		Affected:         model.ApplicabilityConfirmed,
		ValidationStatus: model.ValidationVersion,
		Confidence:       model.ConfidenceHigh,
		Severity:         sev,
		CVSS:             cvssPtr(c.CVSS),
		Explanation: fmt.Sprintf("%s is missing on this host. Microsoft's advisory for %s (%s) lists %s as the fix, "+
			"and Windows Update reports it as applicable and not installed.",
			kb, c.CVE, firstNonEmpty(c.Title, "security update"), kb),
		Evidence:         evidence,
		FixedVersion:     kb,
		Remediation:      remediation,
		DetectionMethod:  "windows_update",
		DetectedOS:       strings.TrimSpace(firstNonEmpty(ws.Product, "Windows") + " " + ws.DisplayVersion + " " + ws.Architecture),
		RequiredBuild:    strings.TrimSpace(c.FixedBuild),
		InstalledUpdates: append([]string(nil), ws.InstalledUpdates...),
		Supersedes:       append([]string(nil), c.Supersedes...),
		AdvisoryID:       kb,
		LastChecked:      &checked,
	}
	return f
}

// mergeWindowsFinding combines two findings for the same CVE from independent
// detection methods without duplicating the finding.
func mergeWindowsFinding(a, b model.Finding) model.Finding {
	if a.DetectionMethod == "" {
		a.DetectionMethod = "windows_build"
	}
	if b.DetectionMethod != "" && !hasDetectionMethod(a.DetectionMethod, b.DetectionMethod) {
		a.DetectionMethod = a.DetectionMethod + "+" + b.DetectionMethod
	}
	if a.RequiredBuild == "" {
		a.RequiredBuild = b.RequiredBuild
	}
	if a.FixedVersion == "" {
		a.FixedVersion = b.FixedVersion
	}
	if a.CVSS == nil {
		a.CVSS = b.CVSS
	} else if b.CVSS != nil && b.CVSS.Score > a.CVSS.Score {
		a.CVSS = b.CVSS
	}
	if a.Severity == model.SeverityUnknown && b.Severity != model.SeverityUnknown {
		a.Severity = b.Severity
	}
	seen := map[string]bool{}
	for _, e := range a.Evidence {
		seen[e.Kind+"\x00"+e.Detail] = true
	}
	for _, e := range b.Evidence {
		key := e.Kind + "\x00" + e.Detail
		if !seen[key] {
			seen[key] = true
			a.Evidence = append(a.Evidence, e)
		}
	}
	for _, s := range b.Supersedes {
		if s != "" && !containsString(a.Supersedes, s) {
			a.Supersedes = append(a.Supersedes, s)
		}
	}
	if strings.TrimSpace(b.Explanation) != "" && !strings.Contains(a.Explanation, b.Explanation) {
		a.Explanation = strings.TrimSpace(a.Explanation + " Windows Update Agent evidence also confirms this vulnerability: " + b.Explanation)
	}
	if a.LastChecked == nil {
		a.LastChecked = b.LastChecked
	}
	return a
}

func hasDetectionMethod(method, want string) bool {
	for _, part := range strings.Split(method, "+") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

func uniqueKBs(fixes []msrc.CVEForKB) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fixes {
		kb := strings.TrimSpace(f.KB)
		if kb == "" || seen[kb] {
			continue
		}
		seen[kb] = true
		out = append(out, kb)
	}
	sort.Strings(out)
	return out
}

func firstFixKB(fixes []msrc.CVEForKB) string {
	for _, f := range fixes {
		if strings.TrimSpace(f.KB) != "" {
			return f.KB
		}
	}
	return ""
}

func firstFixDocument(fixes []msrc.CVEForKB) string {
	for _, f := range fixes {
		if strings.TrimSpace(f.Document) != "" {
			return f.Document
		}
	}
	return ""
}

func normalizeInstalledUpdates(ws *model.WindowsState) ([]string, map[string]int) {
	seen := map[string]bool{}
	sourceSeen := map[string]bool{}
	sources := map[string]int{}
	add := func(raw, source string) {
		kb := msrc.NormalizeKB(raw)
		if kb == "" {
			return
		}
		if !seen[kb] {
			seen[kb] = true
		}
		if source != "" {
			key := source + "\x00" + kb
			if !sourceSeen[key] {
				sourceSeen[key] = true
				sources[source]++
			}
		}
	}
	for _, kb := range ws.InstalledUpdates {
		add(kb, "hotfix")
	}
	for _, d := range ws.InstalledUpdateDetails {
		// WUA history is supplemental and often stale; it must not mask a KB
		// that the current WUA query reports as missing.
		if strings.EqualFold(strings.TrimSpace(d.Source), "wua_history") {
			continue
		}
		st := strings.ToLower(strings.TrimSpace(d.State))
		if strings.HasPrefix(st, "uninstall") || st == "uninstalled" {
			continue
		}
		add(d.KB, firstNonEmpty(d.Source, "detail"))
	}
	out := make([]string, 0, len(seen))
	for kb := range seen {
		out = append(out, kb)
	}
	sort.Strings(out)
	return out, sources
}

func copyStatusMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// windowsSupportStatus reports a conservative servicing-lifecycle status for the
// detected Windows release. Dates are Microsoft's published end-of-servicing
// dates for the mainstream edition; unknown editions are marked unknown rather
// than assumed supported. Lifecycle status is context, never a substitute for
// advisory correlation.
func windowsSupportStatus(product, release, edition string, now time.Time) (string, []string) {
	lowerProduct := strings.ToLower(strings.TrimSpace(product))
	lowerRelease := strings.ToLower(strings.TrimSpace(release))
	lowerEdition := strings.ToLower(strings.TrimSpace(edition))
	enterprise := strings.Contains(lowerEdition, "enterprise") || strings.Contains(lowerEdition, "education") ||
		strings.Contains(lowerEdition, "iot") || strings.Contains(lowerProduct, "enterprise") ||
		strings.Contains(lowerProduct, "education")
	var eol time.Time
	switch {
	case strings.Contains(lowerProduct, "windows 11"):
		switch lowerRelease {
		case "21h2":
			if enterprise {
				eol = dateUTC(2024, 10, 8)
			} else {
				eol = dateUTC(2023, 10, 10)
			}
		case "22h2":
			if enterprise {
				eol = dateUTC(2025, 10, 14)
			} else {
				eol = dateUTC(2024, 10, 8)
			}
		case "23h2":
			if enterprise {
				eol = dateUTC(2026, 11, 10)
			} else {
				eol = dateUTC(2025, 11, 11)
			}
		case "24h2":
			if enterprise {
				eol = dateUTC(2027, 10, 12)
			} else {
				eol = dateUTC(2026, 10, 13)
			}
		case "25h2":
			if enterprise {
				eol = dateUTC(2028, 10, 10)
			} else {
				eol = dateUTC(2027, 10, 12)
			}
		}
	case strings.Contains(lowerProduct, "windows 10"):
		eol = dateUTC(2025, 10, 14)
	case strings.Contains(lowerProduct, "server 2025"):
		eol = dateUTC(2034, 10, 10)
	case strings.Contains(lowerProduct, "server 2022"):
		eol = dateUTC(2031, 10, 14)
	case strings.Contains(lowerProduct, "server 2019"):
		eol = dateUTC(2029, 1, 9)
	case strings.Contains(lowerProduct, "server 2016"):
		eol = dateUTC(2027, 1, 12)
	case strings.Contains(lowerProduct, "server 2012 r2"), strings.Contains(lowerProduct, "server 2012"):
		eol = dateUTC(2023, 10, 10)
	case strings.Contains(lowerProduct, "windows 8.1"), strings.Contains(lowerProduct, "windows 8"):
		eol = dateUTC(2023, 1, 10)
	case strings.Contains(lowerProduct, "windows 7"):
		eol = dateUTC(2020, 1, 14)
	}
	if eol.IsZero() {
		return "unknown", []string{"support lifecycle status is unknown for this Windows product/release"}
	}
	label := release
	if label == "" {
		label = "release"
	}
	if now.After(eol) {
		return "end_of_servicing", []string{fmt.Sprintf(
			"%s %s is past its published end-of-servicing date (%s); findings are limited to the imported Microsoft advisory window and the host may no longer receive security updates",
			product, label, eol.Format("2006-01-02"))}
	}
	return "supported", []string{fmt.Sprintf(
		"%s %s is within its published lifecycle window (end of servicing %s for this edition class)",
		product, label, eol.Format("2006-01-02"))}
}

func dateUTC(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func needsReboot(u model.WindowsUpdate) bool {
	return strings.Contains(strings.ToLower(u.RebootBehavior), "alwaysrequirereboot") ||
		strings.Contains(strings.ToLower(u.RebootBehavior), "canrequestreboot")
}

// binaryVersionMismatches compares the build branch of core OS binaries with
// the installed OS build. FileVersion often carries a trailing build suffix, so
// only the leading numeric version is parsed.
//
// Component revisions are intentionally not compared with the OS UBR: Windows
// services components independently, so a healthy host legitimately has core
// binaries at older revisions than the OS build. For example, Microsoft's
// KB5068865 file list for OS build 22631.6199 ships kernel32.dll 22621.5415,
// KernelBase.dll/ntdll.dll 22621.6060 and ntoskrnl.exe 22621.6199. Only a
// build-branch mismatch (after accounting for enablement-package shared bases)
// indicates mixed OS files and a partial install.
func binaryVersionMismatches(binaries []model.WindowsBinaryVersion, build model.WindowsBuild) []string {
	var out []string
	for _, b := range binaries {
		// winver.exe intentionally keeps a static 10.0.22621.1 file version
		// (older agents 0.4.28 reported it); it is not a servicing artifact.
		if strings.Contains(strings.ToLower(b.Name), "winver.exe") {
			continue
		}
		raw := strings.TrimSpace(b.FileVersion)
		if raw == "" {
			continue
		}
		if i := strings.IndexAny(raw, " ("); i >= 0 {
			raw = raw[:i]
		}
		bv, err := model.ParseWindowsBuild(raw)
		if err != nil {
			continue
		}
		if bv.Major != build.Major || bv.Minor != build.Minor || !binaryBuildBelongsToOS(build.Build, bv.Build) {
			out = append(out, fmt.Sprintf("%s reports file version %s (build branch %s) while the OS reports build %s",
				b.Name, strings.TrimSpace(b.FileVersion), bv.String(), build.String()))
		}
	}
	sort.Strings(out)
	return out
}

// binaryBuildBelongsToOS accepts shared servicing bases used by Windows
// enablement packages: Windows 10 20H2-22H2 (19042-19045) share 19041
// binaries; Windows 11 23H2 (22631/22635) shares 22621 binaries; Windows 11
// 25H2 (26200) shares 26100 binaries. Without this mapping a normal enablement
// update would look like a branch mismatch.
func binaryBuildBelongsToOS(osBuild, binaryBuild int) bool {
	if binaryBuild == osBuild {
		return true
	}
	switch {
	case osBuild >= 19041 && osBuild <= 19045:
		return binaryBuild >= 19041 && binaryBuild <= 19045
	case osBuild >= 22621 && osBuild <= 22635:
		return binaryBuild >= 22621 && binaryBuild <= 22635
	case osBuild >= 26100 && osBuild <= 26200:
		return binaryBuild >= 26100 && binaryBuild <= 26200
	}
	return false
}

func normalizeWindowsSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "important":
		return "high"
	case "moderate":
		return "medium"
	case "low":
		return "low"
	case "high":
		return "high"
	case "medium":
		return "medium"
	}
	return "unknown"
}

func cvssPtr(v float64) *model.CVSS {
	if v <= 0 {
		return nil
	}
	return &model.CVSS{Score: v, Source: "Microsoft"}
}

func stableWindowsID(host, kb, cve string) string {
	parts := []string{strings.ToLower(host), "windows", strings.ToLower(kb), cve}
	sort.Strings(parts) // deterministic regardless of caller ordering
	return "win-" + strings.Join(parts, "-")
}

func pendingDetail(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	return " (" + strings.Join(reasons, ", ") + ")"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
