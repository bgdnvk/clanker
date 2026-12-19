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
	ubuntu := report("openclaw", "SCAN-ubuntu-report", model.Inventory{
		Asset: model.Asset{Hostname: "openclaw", OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64", DistroID: "ubuntu"},
		Packages: []model.Package{
			{Name: "openssl", Version: "3.0.11-0ubuntu3.1", Ecosystem: "Ubuntu:24.04:LTS", Source: model.OriginDpkg, Manager: "dpkg"},
		},
	}, []model.Finding{
		ubuntuFinding("openclaw", "CVE-2026-0001", "openssl", "3.0.11-0ubuntu3.1", "critical", 9.8, true),
		ubuntuFinding("openclaw", "CVE-2026-0002", "openssl", "3.0.11-0ubuntu3.1", "high", 7.5, false),
		ubuntuFinding("openclaw", "CVE-2023-48795", "openssl", "3.0.11-0ubuntu3.1", "medium", 5.9, false),
	}, now)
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

	for _, rep := range []model.Report{ubuntu, windows} {
		payload, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		rec := model.RunRecord{
			ID: rep.ReportID, Host: rep.Metadata.Host,
			StartedAt: now.Add(-time.Minute), FinishedAt: now,
			FindingIDs:   reportFindingIDs(rep.Findings),
			FindingCount: rep.Summary.Total, Actionable: rep.Summary.Actionable,
			KEVCount: rep.Summary.KEVCount,
		}
		if err := store.SaveRun(ctx, rec, payload); err != nil {
			return err
		}
	}
	return nil
}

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
			Mode: "local", Host: host,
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
