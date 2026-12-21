package assess

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/msrc"
)

// A host that ran the Windows Update Agent and has an applicable missing security update must
// produce a finding for the CVE that update fixes — with the KB as the remedy.
func TestApplicableMissingUpdateBecomesAFinding(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsInventory()

	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.VulnerabilityID != "CVE-2026-40001" || f.FixedVersion != "KB5044284" {
		t.Fatalf("finding = %+v", f)
	}
	if f.Severity != "high" { // MSRC "Important" maps to high
		t.Fatalf("severity = %q", f.Severity)
	}
	if f.Affected != model.ApplicabilityConfirmed {
		t.Fatalf("applicability = %q, want confirmed (the update service said so)", f.Affected)
	}
	if !strings.Contains(f.Remediation, "Windows Update") {
		t.Fatalf("remediation does not say how to fix it: %q", f.Remediation)
	}
	// Evidence must name the update, the build and the advisory.
	joined := ""
	for _, e := range f.Evidence {
		joined += e.Kind + ":" + e.Detail + "\n"
	}
	for _, want := range []string{"windows_update", "KB5044284", "installed_build", "10.0.26100.1742"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("evidence missing %q:\n%s", want, joined)
		}
	}
}

// The same update, once installed, must not be reported: absence of a KB is not the test,
// applicability is.
func TestInstalledUpdateIsNotAFinding(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsInventory()
	inv.Windows.InstalledUpdates = []string{"KB5044284"}

	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("installed update still reported: %+v", res.Findings)
	}
}

// If the update service did not run, the honest answer is "not assessed" — not zero findings
// presented as a clean host.
func TestUnavailableUpdateServiceReportsCoverageGap(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsInventory()
	inv.Windows.WUAStatus = "unavailable: access denied"

	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings were invented without an applicability check: %+v", res.Findings)
	}
	if len(res.Limitations) == 0 || !strings.Contains(strings.Join(res.Limitations, " "), "NOT assessed") {
		t.Fatalf("limitations do not warn: %v", res.Limitations)
	}
}

// A missing Windows block means an old agent: the report says so rather than implying safety.
func TestMissingWindowsStateIsReported(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsInventory()
	inv.Windows = nil
	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil || len(res.Findings) != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "did not report Windows servicing data") {
		t.Fatalf("limitations = %v", res.Limitations)
	}
}

// Feature updates and drivers are not vulnerabilities.
func TestNonSecurityUpdatesAreIgnored(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsInventory()
	inv.Windows.MissingUpdates[0].Classification = []string{"Feature Packs"}

	res, _ := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if len(res.Findings) != 0 {
		t.Fatalf("a feature pack became a vulnerability: %+v", res.Findings)
	}
}

// Deterministic identity: two runs produce the same finding id, so reports dedupe.
func TestWindowsFindingsAreDeterministic(t *testing.T) {
	db := msrcTestDB(t)
	a, _ := (&WindowsAssessor{DB: db}).Assess(context.Background(), windowsInventory(), "win01")
	b, _ := (&WindowsAssessor{DB: db}).Assess(context.Background(), windowsInventory(), "win01")
	if len(a.Findings) != 1 || len(b.Findings) != 1 || a.Findings[0].StableID != b.Findings[0].StableID {
		t.Fatalf("ids differ between runs: %q vs %q", a.Findings[0].StableID, b.Findings[0].StableID)
	}
}

func windowsInventory() model.Inventory {
	return model.Inventory{
		Asset: model.Asset{Hostname: "win01", OS: "Windows 11 Pro", OSVersion: "24H2", Arch: "amd64"},
		Windows: &model.WindowsState{
			Product:        "Windows 11 Pro",
			DisplayVersion: "24H2",
			Build:          "10.0.26100.1742",
			WUAStatus:      "ok",
			MissingUpdates: []model.WindowsUpdate{{
				Title:          "2026-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5044284)",
				KBs:            []string{"KB5044284"},
				MsrcSeverity:   "Important",
				Classification: []string{"Security Updates", "Critical Updates"},
				RebootBehavior: "CanRequestReboot",
			}},
		},
	}
}

// msrcTestDB builds a cache containing the fixture advisory for Windows 11 24H2.
func msrcTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if err := msrc.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	doc, err := msrc.ParseDocument([]byte(msrcFixture))
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := msrc.StoreDocumentForTest(db, doc); err != nil {
		t.Fatalf("store: %v", err)
	}
	return db
}

// msrcPatched24H2DB has complete fixed-build metadata so build analysis is
// complete for clean-host assertions.
func msrcPatched24H2DB(t *testing.T) *sql.DB {
	t.Helper()
	product := msrc.Product{ID: "p24", Name: "Windows 11 Version 24H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}}
	doc := msrc.Document{
		ID: "2026-Dec", Title: "December 2026 Security Updates",
		Products: map[string]msrc.Product{"p24": product},
		CVEs: []msrc.CVE{{ID: "CVE-2026-40001", Title: "Windows RCE", Severity: "Important", CVSS: 8.8, Fixes: []msrc.Fix{{
			ProductID: "p24", ProductName: product.Name, KB: "KB5044284", FixedBuild: "10.0.26100.1742",
		}}}},
	}
	return buildFixtureDB(t, 2*time.Hour, doc)
}

const msrcFixture = `<cvrfdoc xmlns="http://www.icasi.org/CVRF/schema/cvrf/1.1">
  <DocumentTitle>December 2026 Security Updates</DocumentTitle>
  <DocumentTracking><Identification><ID>2026-Dec</ID></Identification></DocumentTracking>
  <ProductTree><Branch Type="Vendor" Name="Microsoft"><Branch Type="Product Family" Name="Windows">
    <FullProductName ProductID="12085">Windows 11 Version 24H2 for x64-based Systems</FullProductName>
  </Branch></Branch></ProductTree>
  <Vulnerability><CVE>CVE-2026-40001</CVE><Title>Windows RCE</Title>
    <CVSSScoreSets><ScoreSet><BaseScore>8.8</BaseScore></ScoreSet></CVSSScoreSets>
    <Threats><Threat Type="Severity"><Description>Important</Description></Threat></Threats>
    <Remediations><Remediation Type="2"><Description>5044284</Description>
      <URL>https://catalog.update.microsoft.com/x</URL><ProductID>12085</ProductID></Remediation></Remediations>
  </Vulnerability>
</cvrfdoc>`

// A fully patched host must produce a positive, specific statement — not silence. Silence is what
// made a patched Windows endpoint look like a broken scanner.
func TestPatchedHostSaysSoExplicitly(t *testing.T) {
	db := msrcPatched24H2DB(t)
	inv := windowsInventory()
	inv.Windows.MissingUpdates = nil // nothing applicable
	inv.Windows.InstalledUpdates = []string{"KB5044284", "KB5044285"}

	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	// The clean result is a note, not a limitation: the host was assessed and came back current.
	notes := strings.Join(res.Notes, " ")
	if !strings.Contains(notes, "no missing security updates") {
		t.Fatalf("notes do not state the host is current: %v", res.Notes)
	}
	if !strings.Contains(notes, "Windows 11 Pro 24H2") || !strings.Contains(notes, "10.0.26100.1742") {
		t.Fatalf("notes do not name what was assessed: %v", res.Notes)
	}
	// The application assessment now covers what used to be the undisclosed gap;
	// the Windows assessment names the hand-off explicitly.
	if !strings.Contains(strings.Join(res.Notes, " "), "application-level vulnerability assessment") {
		t.Fatalf("notes do not name the application-assessment hand-off: %v", res.Notes)
	}
}

// A host with only a definition update applicable (Defender signatures) is not vulnerable.
func TestDefinitionUpdatesDoNotProduceFindings(t *testing.T) {
	db := msrcPatched24H2DB(t)
	inv := windowsInventory()
	inv.Windows.MissingUpdates = []model.WindowsUpdate{{
		Title: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602",
		KBs:   []string{"KB2267602"}, Classification: []string{"Definition Updates"},
	}}
	res, _ := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if len(res.Findings) != 0 {
		t.Fatalf("a signature update became a vulnerability: %+v", res.Findings)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "no missing security updates") {
		t.Fatalf("notes should say the host is current: %v", res.Notes)
	}
}

// ---------------------------------------------------------------------------
// Multi-source build/update correlation regression tests.
// ---------------------------------------------------------------------------

func buildFixtureDB(t *testing.T, syncAge time.Duration, docs ...msrc.Document) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if err := msrc.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	cves, fixes := 0, 0
	for _, doc := range docs {
		if doc.Products == nil {
			doc.Products = map[string]msrc.Product{
				"12243": {ID: "12243", Name: "Windows 11 Version 23H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}},
			}
		}
		for _, c := range doc.CVEs {
			cves++
			fixes += len(c.Fixes)
		}
		if err := msrc.StoreDocumentForTest(db, doc); err != nil {
			t.Fatalf("store fixture document: %v", err)
		}
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	msrc.RecordSyncStateForTest(db, msrc.SyncState{
		SyncedAt: now.Add(-syncAge), Documents: len(docs), Stored: len(docs),
		Available: len(docs), CVE: cves, Fixes: fixes, Months: 24,
	})
	return db
}

func buildCVE(id, severity, kb, fixedBuild string) msrc.CVE {
	return msrc.CVE{ID: id, Title: "Windows vulnerability " + id, Severity: severity, CVSS: 8.8, Fixes: []msrc.Fix{{
		ProductID: "12243", ProductName: "Windows 11 Version 23H2 for x64-based Systems",
		KB: kb, FixedBuild: fixedBuild, URL: "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=" + kb,
	}}}
}

func buildDoc(id string, cves ...msrc.CVE) msrc.Document {
	return msrc.Document{
		ID: id, Title: id + " Security Updates",
		Products: map[string]msrc.Product{
			"12243": {ID: "12243", Name: "Windows 11 Version 23H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}},
		},
		CVEs: cves,
	}
}

func windowsBuildInventory(build, wua string, missing ...model.WindowsUpdate) model.Inventory {
	return model.Inventory{
		Asset: model.Asset{Hostname: "win01", OS: "Windows 11 Pro", OSVersion: "23H2", Arch: "amd64"},
		Windows: &model.WindowsState{
			Product: "Windows 11 Pro", DisplayVersion: "23H2", Edition: "Professional",
			Architecture: "amd64", Build: build, WUAStatus: wua, MissingUpdates: missing,
		},
	}
}

func findingForCVE(findings []model.Finding, cve string) *model.Finding {
	for i := range findings {
		if findings[i].VulnerabilityID == cve {
			return &findings[i]
		}
	}
	return nil
}

func TestBuildAnalysisDetectsUninstalledCumulativeUpdateWithoutWUA(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	inv := windowsBuildInventory("10.0.22631.5982", "unavailable: service disabled")
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.VulnerabilityID != "CVE-2025-59505" || f.RequiredBuild != "10.0.22631.6199" || f.FixedVersion != "KB5068865" {
		t.Fatalf("finding = %+v", f)
	}
	if f.DetectionMethod != "windows_build" || f.Affected != model.ApplicabilityConfirmed || f.Confidence != model.ConfidenceHigh {
		t.Fatalf("classification = %s/%s/%s", f.DetectionMethod, f.Affected, f.Confidence)
	}
	if f.Explanation == "" || len(f.Evidence) == 0 {
		t.Fatalf("finding lacks evidence/explanation: %+v", f)
	}
	joined := ""
	for _, e := range f.Evidence {
		joined += e.Kind + ":" + e.Detail + "\n"
	}
	for _, want := range []string{"windows_build", "fixed_build", "10.0.22631.6199", "10.0.22631.5982", "KB5068865"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("evidence missing %q:\n%s", want, joined)
		}
	}
	d := res.Diagnostics
	if d == nil || d.FullBuild != "10.0.22631.5982" || d.UBR != 5982 || d.CVEsEvaluated != 1 || d.ConfirmedVulnerable != 1 || d.BuildFindings != 1 {
		t.Fatalf("diagnostics = %+v", d)
	}
	if !res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatalf("build scope should be complete despite WUA outage: %+v", res.Completeness[model.EvidenceScopeWindowsBuild])
	}
	if res.Completeness[model.EvidenceScopeWindowsUpdates].Complete {
		t.Fatal("WUA scope must be incomplete when WUA did not run")
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "NOT assessed") {
		t.Fatalf("WUA limitation missing: %v", res.Limitations)
	}
}

func TestBuildAnalysisFullyPatchedAndPartiallyPatched(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")),
		buildDoc("2026-Jul",
			buildCVE("CVE-2026-50001", "Important", "KB5082052", "10.0.22631.6936")))

	patched, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.6936", "ok"), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(patched.Findings) != 0 {
		t.Fatalf("fully patched host has findings: %+v", patched.Findings)
	}
	if patched.Diagnostics.CVEsEvaluated != 2 || patched.Diagnostics.CVEsExcluded != 2 || patched.Diagnostics.UncertainAssessments != 0 {
		t.Fatalf("diagnostics = %+v", patched.Diagnostics)
	}
	if len(patched.Diagnostics.Excluded) != 2 || patched.Diagnostics.Excluded[0].Status != "patched" {
		t.Fatalf("exclusion evidence = %+v", patched.Diagnostics.Excluded)
	}

	partial, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.6199", "ok"), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(partial.Findings) != 1 || partial.Findings[0].VulnerabilityID != "CVE-2026-50001" {
		t.Fatalf("partial patch findings = %+v", partial.Findings)
	}
	if partial.Findings[0].RequiredBuild != "10.0.22631.6936" {
		t.Fatalf("required build = %q", partial.Findings[0].RequiredBuild)
	}
	if partial.Diagnostics.CVEsEvaluated != 2 || partial.Diagnostics.CVEsExcluded != 1 {
		t.Fatalf("partial diagnostics = %+v", partial.Diagnostics)
	}
}

func TestSupersededHistoricalKBMissingInWUADoesNotCreateFalsePositive(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	missing := model.WindowsUpdate{
		Title: "2025-11 Cumulative Update for Windows 11 version 23H2 (KB5068865)",
		KBs:   []string{"KB5068865"}, MsrcSeverity: "Critical",
		Classification: []string{"Security Updates"},
	}
	// WUA still advertises an old KB missing, but the installed cumulative build
	// already contains the fix. The build wins and the claim is documented.
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.6199", "ok", missing), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("superseded KB created findings: %+v", res.Findings)
	}
	found := false
	for _, ex := range res.Diagnostics.Excluded {
		if ex.CVE == "CVE-2025-59505" && ex.Status == "superseded" && ex.Method == "windows_update" {
			found = true
		}
	}
	if !found {
		t.Fatalf("superseded claim not documented: %+v", res.Diagnostics.Excluded)
	}
	if !strings.Contains(strings.Join(res.Diagnostics.Warnings, " "), "supersedes") {
		t.Fatalf("conflict warning missing: %v", res.Diagnostics.Warnings)
	}
}

func TestMultipleDetectionMethodsMergeWithoutDuplicateFinding(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	missing := model.WindowsUpdate{
		Title: "2025-11 Cumulative Update for Windows 11 version 23H2 (KB5068865)",
		KBs:   []string{"KB5068865"}, MsrcSeverity: "Critical",
		Classification: []string{"Security Updates"}, RebootBehavior: "CanRequestReboot",
	}
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.5982", "ok", missing), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected one merged finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.DetectionMethod, "windows_build") || !strings.Contains(f.DetectionMethod, "windows_update") {
		t.Fatalf("detection methods = %q", f.DetectionMethod)
	}
	kinds := map[string]bool{}
	for _, e := range f.Evidence {
		kinds[e.Kind] = true
	}
	if !kinds["windows_build"] || !kinds["windows_update"] {
		t.Fatalf("merged evidence missing source kinds: %+v", kinds)
	}
	if res.Diagnostics.DuplicateEvidence != 1 || res.Diagnostics.BuildFindings != 1 || res.Diagnostics.WUAFindings != 1 {
		t.Fatalf("duplicate diagnostics = %+v", res.Diagnostics)
	}
}

func TestConflictingSourcesRecordPrecedenceWhenWUAReportsZeroMissing(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.5982", "ok"), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("build finding missing when WUA reports nothing: %+v", res.Findings)
	}
	if !strings.Contains(strings.Join(res.Diagnostics.Warnings, " "), "build evidence takes precedence") {
		t.Fatalf("source disagreement not recorded: %v", res.Diagnostics.Warnings)
	}
}

func TestStaleAdvisoryDataLowersConfidenceAndMarksBuildIncomplete(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 60*24*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.5982", "ok"), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Confidence != model.ConfidenceMedium {
		t.Fatalf("stale advisory finding = %+v", res.Findings)
	}
	if res.Diagnostics.AdvisoryFreshness != "stale" {
		t.Fatalf("freshness = %q", res.Diagnostics.AdvisoryFreshness)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("stale advisory data must not yield a complete build scope")
	}
	// A patched host with stale advisories must not produce a clean build note.
	patched, _ := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.6199", "ok"), "win01")
	if len(patched.Findings) != 0 {
		t.Fatalf("patched stale findings = %+v", patched.Findings)
	}
	for _, n := range patched.Notes {
		if strings.Contains(n, "Window build correlation checked") || strings.Contains(n, "no applicable CVE was fixed above this build") {
			t.Fatalf("stale advisory data produced a clean build note: %v", patched.Notes)
		}
	}
}

func TestMalformedBuildStillAllowsWUAFallbackAndReportsIncomplete(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsBuildInventory("not-a-build", "ok")
	inv.Windows.InstalledUpdates = []string{"KB5044284"}
	wua := windowsInventory()
	wua.Windows.Build = "not-a-build"
	wua.Windows.WUAStatus = "ok"
	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), wua, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnerabilityID != "CVE-2026-40001" {
		t.Fatalf("WUA fallback finding = %+v", res.Findings)
	}
	if res.Findings[0].DetectionMethod != "windows_update" {
		t.Fatalf("detection method = %q", res.Findings[0].DetectionMethod)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete || res.Diagnostics.BuildValid {
		t.Fatalf("malformed build must mark build scope incomplete: %+v", res.Diagnostics)
	}
	_ = inv
}

func TestNoAdvisoryMatchDoesNotClaimHostIsPatched(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	other := msrc.Document{
		ID: "2025-Nov", Title: "November 2025 Security Updates",
		Products: map[string]msrc.Product{
			"999": {ID: "999", Name: "Windows 10 Version 22H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}},
		},
		CVEs: []msrc.CVE{{
			ID: "CVE-2025-99999", Title: "Other Windows release", Severity: "Important", CVSS: 7.8,
			Fixes: []msrc.Fix{{ProductID: "999", ProductName: "Windows 10 Version 22H2 for x64-based Systems",
				KB: "KB5000001", FixedBuild: "10.0.19045.9999"}},
		}},
	}
	// Advisory data exists, but nothing in the imported window matches this OS.
	db := buildFixtureDB(t, 2*time.Hour, other)
	inv := windowsBuildInventory("10.0.22631.6199", "ok")
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("no advisory match must not be complete")
	}
	joined := strings.Join(res.Limitations, " ")
	if !strings.Contains(joined, "no Microsoft security advisory fix") {
		t.Fatalf("missing no-match limitation: %v", res.Limitations)
	}
	for _, n := range res.Notes {
		if strings.Contains(n, "no applicable CVE was fixed above this build") {
			t.Fatalf("no-match produced clean note: %v", res.Notes)
		}
	}
}

func TestUnsupportedWindowsLifecycleIsReportedAndAdvisoryWindowExplicit(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov"))
	inv := windowsBuildInventory("6.1.7601.24545", "ok")
	inv.Windows.Product = "Windows 7 Professional"
	inv.Windows.DisplayVersion = "SP1"
	inv.Asset.OS = "Windows 7 Professional"
	inv.Asset.OSVersion = "SP1"
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if res.Diagnostics.SupportStatus != "end_of_servicing" {
		t.Fatalf("support status = %q notes=%v", res.Diagnostics.SupportStatus, res.Diagnostics.SupportNotes)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("no matching advisory for unsupported Windows must be incomplete, not clean")
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "end-of-servicing") {
		t.Fatalf("lifecycle limitation missing: %v", res.Limitations)
	}
}

func TestPendingRebootIsReported(t *testing.T) {
	db := msrcTestDB(t)
	inv := windowsFixtureForReboot()
	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "pending reboot") {
		t.Fatalf("pending reboot limitation missing: %v", res.Limitations)
	}
}

func windowsFixtureForReboot() model.Inventory {
	inv := windowsInventory()
	inv.Windows.MissingUpdates = nil
	inv.Windows.PendingReboot = true
	inv.Windows.PendingReasons = []string{"Windows Update reboot required"}
	return inv
}

func TestWindowsBuildDiagnosticsIncludeInstalledUpdateSources(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov"))
	inv := windowsBuildInventory("10.0.22631.6199", "ok")
	inv.Windows.InstalledUpdates = []string{"KB5068865"}
	inv.Windows.InstalledUpdateDetails = []model.InstalledUpdate{
		{KB: "KB5068865", Source: "hotfix", State: "installed"},
		{KB: "KB5068865", Source: "wua_history", State: "install_succeeded"},
		{KB: "KB5068865", Source: "dism", State: "Installed"},
	}
	inv.Windows.ServicingPackages = []model.WindowsServicingPackage{{Name: "Package_for_RollupFix~x~22621.6199.1.16", Version: "22621.6199.1.16", State: "installed", ReleaseType: "Security Update"}}
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if res.Diagnostics.InstalledUpdateCount != 1 || res.Diagnostics.InstalledUpdateSources["hotfix"] == 0 {
		t.Fatalf("installed diagnostics = %+v", res.Diagnostics)
	}
}

func TestPartialAdvisorySyncIsReportedIncomplete(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	msrc.RecordSyncStateForTest(db, msrc.SyncState{
		SyncedAt: now.Add(-time.Hour), Documents: 1, Stored: 1, Available: 2,
		CVE: 1, Fixes: 1, Months: 24,
		Skipped: []string{"2025-Oct (failed: HTTP 500)"},
	})
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).
		Assess(context.Background(), windowsBuildInventory("10.0.22631.5982", "ok"), "win01")
	if err != nil {
		t.Fatal(err)
	}
	if res.Diagnostics.AdvisoryFreshness != "partial" {
		t.Fatalf("freshness = %q", res.Diagnostics.AdvisoryFreshness)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("partial advisory sync must mark build scope incomplete")
	}
	if !strings.Contains(strings.Join(res.Diagnostics.Warnings, " "), "skipped 1 document") {
		t.Fatalf("partial warning missing: %v", res.Diagnostics.Warnings)
	}
}

func TestMissingReleaseIsDerivedFromBuildForBranchScopedFixes(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	product24 := msrc.Product{ID: "p24", Name: "Windows 11 Version 24H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}}
	doc := msrc.Document{
		ID: "2025-Nov", Products: map[string]msrc.Product{"p24": product24},
		CVEs: []msrc.CVE{{ID: "CVE-2026-60001", Title: "Windows RCE", Severity: "Important", CVSS: 8.0, Fixes: []msrc.Fix{{
			ProductID: "p24", ProductName: product24.Name, KB: "KB5070001", FixedBuild: "10.0.26100.2000",
		}}}},
	}
	db := buildFixtureDB(t, 2*time.Hour, doc)
	inv := windowsBuildInventory("10.0.26100.1000", "ok")
	inv.Windows.DisplayVersion = ""
	inv.Asset.OSVersion = ""
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnerabilityID != "CVE-2026-60001" {
		t.Fatalf("24H2 build with missing DisplayVersion should derive release and detect the fix: %+v", res.Findings)
	}
	if res.Diagnostics.DisplayVersion != "24H2" {
		t.Fatalf("derived release = %q, want 24H2", res.Diagnostics.DisplayVersion)
	}
}

func TestUnknownReleaseNeverUsesAnotherBranchesFixedBuild(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	// Advisory only has a 23H2 fix (22631.x). Host is 24H2 (26100.x) with
	// DisplayVersion missing. The old behaviour matched all Windows 11 releases
	// and took the lower 23H2 fix, marking the 24H2 host patched.
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	inv := windowsBuildInventory("10.0.26100.1000", "ok")
	inv.Windows.DisplayVersion = ""
	inv.Asset.OSVersion = ""
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("24H2 must not be declared vulnerable by a 23H2-only fix, got %+v", res.Findings)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("no branch-matched advisory must not be complete")
	}
	for _, ex := range res.Diagnostics.Excluded {
		if ex.CVE == "CVE-2025-59505" && ex.Status == "patched" {
			t.Fatalf("24H2 host marked patched by 23H2 fix: %+v", ex)
		}
	}
}

func TestCrossBranchFixedBuildIsNotAppliedAsPatched(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	// Even if a product name matches 24H2, a fixed build from 23H2 must never
	// be used to mark the host patched.
	product24 := msrc.Product{ID: "p24", Name: "Windows 11 Version 24H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}}
	doc := msrc.Document{
		ID: "2025-Nov", Products: map[string]msrc.Product{"p24": product24},
		CVEs: []msrc.CVE{{ID: "CVE-2026-60002", Title: "Windows RCE", Severity: "Important", CVSS: 8.0, Fixes: []msrc.Fix{{
			ProductID: "p24", ProductName: product24.Name, KB: "KB5068865", FixedBuild: "10.0.22631.6199",
		}}}},
	}
	db := buildFixtureDB(t, 2*time.Hour, doc)
	inv := windowsBuildInventory("10.0.26100.1000", "ok")
	inv.Windows.DisplayVersion = "24H2"
	inv.Asset.OSVersion = "24H2"
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("cross-branch fix must not create/clear findings: %+v", res.Findings)
	}
	foundBranchNote := false
	for _, ex := range res.Diagnostics.Excluded {
		if ex.CVE == "CVE-2026-60002" && ex.Status == "not_applicable" && strings.Contains(ex.Reason, "branch") {
			foundBranchNote = true
		}
	}
	if !foundBranchNote {
		t.Fatalf("missing branch-mismatch exclusion: %+v", res.Diagnostics.Excluded)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("cross-branch advisory must leave build scope incomplete")
	}
}

func TestAmbiguousReleaseWithoutBuildRefusesPatchedVerdicts(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.6199")))
	inv := windowsBuildInventory("not-a-build", "ok")
	inv.Windows.DisplayVersion = ""
	inv.Asset.OSVersion = ""
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("unknown release and invalid build must not be complete")
	}
	joined := strings.Join(res.Limitations, " ")
	if !strings.Contains(joined, "release is unknown") {
		t.Fatalf("missing ambiguous-release limitation: %v", res.Limitations)
	}
	for _, ex := range res.Diagnostics.Excluded {
		if ex.CVE == "CVE-2025-59505" && ex.Status == "patched" {
			t.Fatalf("patched verdict issued without a resolvable branch: %+v", ex)
		}
	}
}

func TestRefreshedMSRCAdvisoryUsesCorrectedFixedBuild(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	db := buildFixtureDB(t, 2*time.Hour, buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068865", "10.0.22631.1000")))
	// Publisher corrects the fixed build upward in the same document.
	corrected := buildDoc("2025-Nov",
		buildCVE("CVE-2025-59505", "Critical", "KB5068866", "10.0.22631.2000"))
	if err := msrc.StoreDocumentForTest(db, corrected); err != nil {
		t.Fatal(err)
	}
	inv := windowsBuildInventory("10.0.22631.1500", "ok")
	res, err := (&WindowsAssessor{DB: db, Now: func() time.Time { return now }}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("stale lower fixed build masked vulnerable host: findings=%+v excluded=%+v", res.Findings, res.Diagnostics.Excluded)
	}
	if res.Findings[0].RequiredBuild != "10.0.22631.2000" || res.Findings[0].FixedVersion != "KB5068866" {
		t.Fatalf("finding used stale advisory row: %+v", res.Findings[0])
	}
}
