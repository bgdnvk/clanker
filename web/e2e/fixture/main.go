// Command fixture builds the deterministic database the Playwright suite
// runs against. It exists because the suite must not depend on whatever
// happens to be in the developer's live cache: a fixture asset or finding
// disappearing from a real cache silently breaks unrelated specs.
//
// Build:
//
//	go run ./web/e2e/fixture -o /tmp/e2e-fixture.db
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/cpe"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

func main() {
	out := flag.String("o", "", "output database path (required)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "-o is required")
		os.Exit(2)
	}
	if err := build(*out); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		os.Exit(1)
	}
	fmt.Println("fixture written to", *out)
}

func build(path string) error {
	os.Remove(path)
	store, err := intel.OpenStore(path)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	// Intelligence state: fresh feeds so the overview renders real numbers.
	if err := store.SaveKEV(ctx, []intel.KEVEntry{
		{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01", Name: "fixture", URL: "https://example.com/kev"},
	}); err != nil {
		return err
	}
	if err := store.SaveEPSS(ctx, []intel.EPSSEntry{
		{CVE: "CVE-2026-0001", Score: 0.6, Percentile: 0.9},
		{CVE: "CVE-2026-0002", Score: 0.2, Percentile: 0.6},
	}, 10); err != nil {
		return err
	}
	if err := store.RecordSyncAt(ctx, "KEV", 1, "fixture", now); err != nil {
		return err
	}
	if err := store.RecordSyncAt(ctx, "EPSS", 2, "fixture", now); err != nil {
		return err
	}
	// A non-matching sentinel advisory keeps the fixture's offline local scan
	// valid without changing any package verdict.
	if err := store.SaveAdvisories(ctx, []intel.Advisory{{
		ID: "FIXTURE-OSV-1", Source: "OSV", Summary: "Fixture sentinel advisory",
		FetchedAt: now,
	}}); err != nil {
		return err
	}
	if err := nvd.EnsureSchema(store.DB()); err != nil {
		return err
	}
	ns := nvd.NewStore(store.DB())
	chromeCVE := nvd.Record{
		ID: "CVE-2026-0002", Status: "Analyzed",
		Description: "Fixture: out of bounds access in Chrome.",
		Metrics:     []nvd.CVSSMetric{{Version: "3.1", Score: 9.1, Severity: "critical", Type: "Primary"}},
		Configs: []cpe.Node{{Operator: "OR", Matches: []cpe.Match{{
			Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", Vulnerable: true,
			Range: cpe.Range{EndExcluding: "120.0.6099.224"}, MatchCriteriaID: "mc-1",
		}}}},
	}
	if _, _, err := ns.SaveCVEs(ctx, []nvd.Record{chromeCVE}, now); err != nil {
		return err
	}
	seq, _ := ns.RecordSyncStart(ctx, "cves", "full", time.Time{}, time.Time{}, now)
	_ = ns.RecordSyncFinish(ctx, seq, "ok", 1, 1, 0, 0, "", now)
	seq2, _ := ns.RecordSyncStart(ctx, "cpes", "full", time.Time{}, time.Time{}, now)
	_ = ns.RecordSyncFinish(ctx, seq2, "ok", 1, 1, 0, 0, "", now)

	// A vulnerable Ubuntu asset named "openclaw" (the route specs visit it).
	ubuntuInv := model.Inventory{
		Asset: model.Asset{Hostname: "openclaw", OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64", DistroID: "ubuntu"},
		Packages: []model.Package{
			{Name: "openssl", Version: "3.0.11-0ubuntu3.1", Ecosystem: "Ubuntu:24.04:LTS", Source: model.OriginDpkg, Manager: "dpkg"},
		},
	}
	crit := ubuntuFinding("openclaw", "CVE-2026-0001", "openssl", "3.0.11-0ubuntu3.1", "critical", 9.8, true)
	high := ubuntuFinding("openclaw", "CVE-2026-0002", "openssl", "3.0.11-0ubuntu3.1", "high", 7.5, false)
	high2 := ubuntuFinding("openclaw", "CVE-2026-0005", "openssl", "3.0.11-0ubuntu3.1", "high", 7.2, false)
	med := ubuntuFinding("openclaw", "CVE-2023-48795", "openssl", "3.0.11-0ubuntu3.1", "medium", 5.9, false)
	low := ubuntuFinding("openclaw", "CVE-2026-0006", "openssl", "3.0.11-0ubuntu3.1", "low", 3.1, false)
	info := ubuntuFinding("openclaw", "CVE-2026-0007", "openssl", "3.0.11-0ubuntu3.1", "none", 0.1, false)
	historySpecs := []struct {
		id       string
		at       time.Time
		findings []model.Finding
		reopened int
	}{
		{"SCAN-ubuntu-h1", now.AddDate(0, 0, -8), []model.Finding{crit, high, high2, med}, 0},
		{"SCAN-ubuntu-h2", now.AddDate(0, 0, -6), []model.Finding{crit, high, med}, 0},
		{"SCAN-ubuntu-h3", now.AddDate(0, 0, -4), []model.Finding{crit, high, high2, med}, 1},
		{"SCAN-ubuntu-h4", now.AddDate(0, 0, -2), []model.Finding{crit, high, high2, low, med, info}, 0},
	}
	var ubuntuHistory []model.Report
	for _, h := range historySpecs {
		ubuntuHistory = append(ubuntuHistory, report("openclaw", h.id, ubuntuInv, h.findings, h.at))
	}
	snap := model.Finding{
		FindingID: "FIX-CVE-2026-7788", Asset: "openclaw", Product: "thunderbird",
		InstalledVersion: "2:1snap1-0ubuntu3", AdvisoryID: "UBUNTU-CVE-2026-7788",
		Ecosystem: "Ubuntu:24.04:LTS", VulnerabilityID: "CVE-2026-7788", Source: "Ubuntu",
		Affected: model.ApplicabilityNeedsInvestigation, ValidationStatus: model.ValidationVersion,
		Confidence: model.ConfidenceMedium, Severity: "high",
		CVSS:        &model.CVSS{Score: 7.0, Source: "Ubuntu"},
		Remediation: "Use the snap-packaged Thunderbird; the transitional deb is not a real build.",
		Explanation: "fixture: snap transition package cannot be matched by deb version ranges.",
		Evidence: []model.Evidence{
			{Kind: "installed_version", Detail: "thunderbird 2:1snap1-0ubuntu3 installed", Source: "dpkg"},
			{Kind: "advisory", Detail: "fixture advisory", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-7788", Source: "NVD"},
		},
		RiskScore: 30.0,
	}
	ubuntu := report("openclaw", "SCAN-ubuntu-report", ubuntuInv, []model.Finding{crit, high, med, snap}, now)
	ubuntuHistory = append(ubuntuHistory, ubuntu)
	// A clean Windows asset with application coverage and Windows scan diagnostics.
	windows := report("guard-desktop", "SCAN-windows-report", model.Inventory{
		Asset:   model.Asset{Hostname: "guard-desktop", OS: "Windows", OSVersion: "11", Arch: "x64"},
		Windows: &model.WindowsState{Product: "Windows 11 Pro", DisplayVersion: "23H2", Build: "10.0.22631.6199", WUAStatus: "ok"},
		Packages: []model.Package{
			{Name: "Google Chrome (64-bit)", Version: "120.0.6099.224", Ecosystem: "Windows", Source: model.OriginManifest, Manager: "windows-registry", Vendor: "Google LLC"},
		},
	}, nil, now)
	windows.WindowsDiagnostics = &model.WindowsDiagnostics{
		AssessedAt: now, Product: "Windows 11 Pro", Edition: "Professional", DisplayVersion: "23H2",
		Architecture: "amd64", SupportStatus: "end_of_servicing", BuildNumber: "22631", UBR: 6199,
		FullBuild: "10.0.22631.6199", BuildValid: true, InstalledUpdateCount: 4, MissingUpdateCount: 0,
		WUAStatus: "ok", AdvisoryFreshness: "fresh", AdvisoryDocuments: 24, AdvisoryOldest: "2025-Jan",
		AdvisoryNewest: "2026-Dec", FixedBuildFixes: 900, CVEsEvaluated: 5, CVEsExcluded: 5,
		ConfirmedVulnerable: 0, BuildFindings: 0, WUAFindings: 0, BuildConfidence: "high",
		Warnings: []string{"Windows Update Agent reported missing update evidence that installed build 10.0.22631.6199 already supersedes (1 CVE/KB claim(s)); those claims were excluded"},
		Excluded: []model.WindowsCVEExclusion{{
			CVE: "CVE-2025-59505", Status: "superseded", Method: "windows_update",
			Reason:     "Windows Update Agent reports KB5068865 missing, but installed build 10.0.22631.6199 already includes its fix (fixed build 10.0.22631.6199)",
			FixedBuild: "10.0.22631.6199", KB: "KB5068865", Document: "2025-Nov",
		}},
	}

	// A larger host gives the findings page enough rows to exercise the
	// 100-row cap and its "Showing 100 of N" disclosure deterministically.
	capFindings := make([]model.Finding, 0, 101)
	for i := 1; i <= 101; i++ {
		capFindings = append(capFindings, ubuntuFinding("cap-host", fmt.Sprintf("CVE-2027-%04d", i),
			"openssl", "3.0.11-0ubuntu3.1", "low", 2.1, false))
	}
	capReport := report("cap-host", "SCAN-cap-report",
		model.Inventory{
			Asset:    model.Asset{Hostname: "cap-host", OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64", DistroID: "ubuntu"},
			Packages: []model.Package{{Name: "openssl", Version: "3.0.11-0ubuntu3.1", Ecosystem: "Ubuntu:24.04:LTS", Source: model.OriginDpkg, Manager: "dpkg"}},
		}, capFindings, now)

	allReports := append(append([]model.Report{}, ubuntuHistory...), windows)
	allReports = append(allReports, capReport)
	for _, rep := range allReports {
		payload, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		finished := now
		if rep.Metadata.FinishedAt != nil {
			finished = *rep.Metadata.FinishedAt
		}
		rec := model.RunRecord{
			ID: rep.ReportID, Host: rep.Metadata.Host,
			StartedAt: finished.Add(-time.Minute), FinishedAt: finished,
			Complete:     rep.Metadata.Complete,
			FindingIDs:   reportFindingIDs(rep.Findings),
			FindingCount: rep.Summary.Total, Actionable: rep.Summary.Actionable,
			KEVCount: rep.Summary.KEVCount,
		}
		if err := store.SaveRun(ctx, rec, payload); err != nil {
			return err
		}
	}
	// Seed immutable trend snapshots. The fixture sets reopened explicitly to
	// exercise the reopen lifecycle; real servers capture it from reconciliation.
	trendStore, err := trends.New(store.DB())
	if err != nil {
		return err
	}
	for _, rep := range allReports {
		in, ok := trends.FromReport(rep, trends.BuildOptions{Source: trends.SourceScan})
		if !ok {
			return fmt.Errorf("fixture report %s is not complete", rep.ReportID)
		}
		reopened := 0
		for _, h := range historySpecs {
			if h.id == rep.ReportID {
				reopened = h.reopened
			}
		}
		in.Reopened = &reopened
		if _, err := trendStore.Record(ctx, in); err != nil {
			return fmt.Errorf("fixture trend %s: %w", rep.ReportID, err)
		}
	}
	return nil
}

var fixtureFeedAt = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

func boolPtr(v bool) *bool { return &v }

func report(host, id string, inv model.Inventory, findings []model.Finding, now time.Time) model.Report {
	if findings == nil {
		findings = []model.Finding{}
	}
	summary := model.Summary{
		Total:      len(findings),
		BySeverity: map[string]int{},
		ByAffected: map[string]int{},
		Actionable: 0,
	}
	for _, f := range findings {
		summary.BySeverity[f.Severity]++
		summary.ByAffected[string(f.Affected)]++
		if f.Affected != model.ApplicabilityNotAffected {
			summary.Actionable++
		}
		if f.CISAKEV {
			summary.KEVCount++
		}
	}
	return model.Report{
		SchemaVersion: "1.0",
		ReportID:      id,
		Metadata: model.ScanMetadata{
			ToolVersion: "fixture", StartedAt: now.Add(-time.Minute), FinishedAt: &now,
			Mode: "local", Host: host, Complete: boolPtr(true),
			FeedFreshness: []model.FeedState{{Source: "KEV", LastSync: &fixtureFeedAt, Records: 1}},
			Coverage: model.Coverage{
				PackagesInspected: len(inv.Packages),
				PackagesMatched:   len(findings),
				Sources:           []string{"OSV (fixture)"},
				Notes:             []string{"fixture assessment"},
			},
		},
		Inventory: inv,
		Findings:  findings,
		Summary:   summary,
	}
}

func ubuntuFinding(asset, cve, product, version, sev string, score float64, kev bool) model.Finding {
	f := model.Finding{
		FindingID: "FIX-" + cve, Asset: asset, Product: product, InstalledVersion: version,
		AdvisoryID: "UBUNTU-" + cve,
		Ecosystem:  "Ubuntu:24.04:LTS", VulnerabilityID: cve, Source: "Ubuntu",
		Affected: model.ApplicabilityConfirmed, ValidationStatus: model.ValidationVersion,
		Confidence: model.ConfidenceHigh, Severity: sev,
		CVSS:         &model.CVSS{Score: score, Source: "Ubuntu"},
		FixedVersion: "3.0.13-0ubuntu3.9",
		Remediation:  "Upgrade " + product + " to 3.0.13-0ubuntu3.9 or later.",
		Explanation:  "fixture: vendor enumeration lists the installed build as affected.",
		Evidence: []model.Evidence{
			{Kind: "installed_version", Detail: product + " " + version + " installed"},
			{Kind: "vendor_binary_enumerated", Detail: "Ubuntu binary " + product + " is listed at affected version " + version},
			{Kind: "advisory", Detail: "fixture advisory", URL: "https://nvd.nist.gov/vuln/detail/" + cve, Source: "NVD"},
		},
		RiskScore: 41.7,
	}
	if kev {
		f.CISAKEV = true
		f.KEV = &model.KEVInfo{CVEID: cve, DateAdded: "2026-11-01"}
	}
	return f
}

func reportFindingIDs(findings []model.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.FindingID)
	}
	return out
}
