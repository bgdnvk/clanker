package apps

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/cpe"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/norm"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+t.TempDir()+"/apps.db?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := nvd.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	return db
}

// seedChromeCVE stores one CVE: affected chrome < 120.0.6099.224.
func seedChromeCVE(t *testing.T, db *sql.DB) {
	t.Helper()
	cfg := cpe.Node{
		Operator: "OR",
		Matches: []cpe.Match{
			{
				Criteria:        "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
				MatchCriteriaID: "mc-1",
				Vulnerable:      true,
				Range:           cpe.Range{EndExcluding: "120.0.6099.224"},
			},
			{
				Criteria:        "cpe:2.3:a:google:chrome:120.0.6099.224:*:*:*:*:*:*:*",
				MatchCriteriaID: "mc-2",
				Vulnerable:      false,
			},
		},
	}
	rec := nvd.Record{
		ID:          "CVE-2024-0519",
		Status:      "Analyzed",
		Description: "Out of bounds memory access in V8 in Google Chrome prior to 120.0.6099.224.",
		Metrics:     []nvd.CVSSMetric{{Version: "3.1", Score: 8.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", Severity: "high", Type: "Primary"}},
		Configs:     []cpe.Node{cfg},
		References:  []nvd.Reference{{URL: "https://chromereleases.googleblog.com/2024/01/stable-channel-update-for-desktop_16.html"}},
	}
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func windowsInventory(pkgs ...model.Package) model.Inventory {
	return model.Inventory{
		Asset:    model.Asset{Hostname: "win-test", OS: "Windows", OSVersion: "11", Arch: "x64"},
		Windows:  &model.WindowsState{Product: "Windows 11 Pro", DisplayVersion: "23H2", Build: "10.0.22631.3155"},
		Packages: pkgs,
	}
}

func chromePkg(version string) model.Package {
	return model.Package{
		Name: "Google Chrome (64-bit)", Version: version,
		Ecosystem: model.EcosystemWindows, Source: model.OriginManifest,
		Manager: "windows-registry", Vendor: "Google LLC", Arch: "x64",
	}
}

func TestVulnerableApplicationConfirmed(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	store := nvd.NewStore(db)
	now := time.Now().UTC()
	_, _ = store.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = store.RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("120.0.6099.109")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.VulnerabilityID != "CVE-2024-0519" {
		t.Fatalf("wrong CVE: %s", f.VulnerabilityID)
	}
	if f.Affected != model.ApplicabilityConfirmed {
		t.Fatalf("deterministic mapping + NVD range match must be confirmed, got %s (%s)", f.Affected, f.Explanation)
	}
	if f.Confidence != model.ConfidenceHigh {
		t.Fatalf("confidence = %s", f.Confidence)
	}
	if f.Severity != "high" || f.CVSS == nil || f.CVSS.Score != 8.8 {
		t.Fatalf("severity/cvss: %s %+v", f.Severity, f.CVSS)
	}
	if f.FixedVersion != "120.0.6099.224" {
		t.Fatalf("fixed version must come from the non-vulnerable criteria: %q", f.FixedVersion)
	}
	// Evidence must let a human reproduce the verdict.
	kinds := map[string]bool{}
	for _, e := range f.Evidence {
		kinds[e.Kind] = true
	}
	for _, want := range []string{"inventory", "normalization", "nvd_cpe_match", "vendor_advisory"} {
		if !kinds[want] {
			t.Errorf("missing evidence kind %q: %+v", want, f.Evidence)
		}
	}
	if f.VendorAdvisory == nil || f.VendorAdvisory.URL == "" {
		t.Error("vendor advisory must be attached")
	}
	if f.Remediation == "" {
		t.Error("remediation must be present")
	}
}

func TestPatchedApplicationNotVulnerable(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	store := nvd.NewStore(db)
	now := time.Now().UTC()
	_, _ = store.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = store.RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("120.0.6099.224")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("patched version must produce no findings: %+v", res.Findings)
	}
	if res.Coverage.ExcludedCVEs != 1 {
		t.Fatalf("the evaluated-but-not-applicable CVE must be counted as excluded: %+v", res.Coverage)
	}
	if res.Coverage.Evaluated != 1 {
		t.Fatalf("the patched application WAS evaluated: %+v", res.Coverage)
	}
	// The note must state that a real evaluation happened.
	found := false
	for _, n := range res.Notes {
		if contains(n, "evaluated") {
			found = true
		}
	}
	if !found {
		t.Fatalf("coverage note missing: %v", res.Notes)
	}
}

func TestIncludeNotAffectedKeepsRecords(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	store := nvd.NewStore(db)
	now := time.Now().UTC()
	_, _ = store.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = store.RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }, IncludeNotAffected: true}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("120.0.6099.224")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Affected != model.ApplicabilityNotAffected {
		t.Fatalf("not-affected record must be kept for review: %+v", res.Findings)
	}
}

func TestFuzzyMappingIsOnlyPotential(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	store := nvd.NewStore(db)
	now := time.Now().UTC()
	_, _ = store.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = store.RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	// A typo'd display name: the deterministic rules must not match.
	pkg := chromePkg("120.0.6099.109")
	pkg.Name = "Googl Chrome 120"
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(pkg))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.VulnerabilityID == "CVE-2024-0519" {
			if f.Affected != model.ApplicabilityPotential {
				t.Fatalf("fuzzy mapping must never establish vulnerability: %s", f.Affected)
			}
			if f.Confidence != model.ConfidenceLow {
				t.Fatalf("fuzzy confidence must be low: %s", f.Confidence)
			}
			return
		}
	}
	t.Fatalf("fuzzy candidate should still surface the CVE as potential: %+v", res.Findings)
}

func TestWindowsAppxComponentDoesNotMatchEdgeByVendorPrefix(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-edge", Vulnerable: true,
	}}}
	rec := nvd.Record{
		ID: "CVE-2020-16009", Status: "Analyzed",
		Description: "Inappropriate implementation in V8 in Google Chrome prior to 87.0.4280.141 allowed a remote attacker to potentially exploit heap corruption via a crafted HTML page.",
		Configs:     []cpe.Node{cfg},
	}
	store := nvd.NewStore(db)
	now := time.Now().UTC()
	if _, _, err := store.SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = store.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = store.RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)
	pkg := model.Package{
		Name: "Microsoft.CredDialogHost", Version: "10.0.19595.1001",
		Ecosystem: model.EcosystemWindows, Source: model.OriginAppx, Manager: "appx",
		Vendor: "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
	}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(pkg))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.VulnerabilityID == "CVE-2020-16009" && f.Product == "microsoft/edge" {
			t.Fatalf("CredDialogHost must not be mapped to Edge: %+v", f)
		}
	}
}

func TestUnrecognizedSoftwareIsVisible(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	store := nvd.NewStore(db)
	now := time.Now().UTC()
	_, _ = store.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = store.RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	pkg := model.Package{Name: "Custom Internal Widget 3.14", Version: "3.14", Ecosystem: model.EcosystemWindows, Source: model.OriginManifest}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(pkg))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("unrecognized software must produce no findings: %+v", res.Findings)
	}
	if len(res.Coverage.Unrecognized) != 1 || res.Coverage.Unrecognized[0] != "Custom Internal Widget 3.14" {
		t.Fatalf("unrecognized software must be a visible coverage gap: %+v", res.Coverage)
	}
	if len(res.Limitations) == 0 {
		t.Fatal("a limitation must explain the unrecognized application")
	}
}

func TestRejectedCVEExcluded(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	rec := nvd.Record{ID: "CVE-2024-9999", Status: "Rejected", Description: "DO NOT USE.",
		Configs: []cpe.Node{{Operator: "OR", Matches: []cpe.Match{
			{Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", Vulnerable: true},
		}}}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 2, 2, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("120.0.6099.109")))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.VulnerabilityID == "CVE-2024-9999" {
			t.Fatalf("rejected CVE must never become a finding: %+v", f)
		}
	}
	if res.Coverage.ExcludedCVEs != 1 {
		t.Fatalf("rejected CVE must be counted as excluded: %+v", res.Coverage)
	}
}

func TestVendorAdvisoryOverridesNVD(t *testing.T) {
	db := openDB(t)
	// NVD says affected < 125.0.0.0, but the vendor advisory says the fix
	// shipped in 124.0.6367.201. Installed 124.0.6367.201 → not affected.
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", Vulnerable: true,
		Range: cpe.Range{EndExcluding: "125.0.0.0"},
	}}}
	rec := nvd.Record{ID: "CVE-2024-4671", Status: "Analyzed", Description: "Use after free in Visuals.",
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("124.0.6367.201")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("vendor advisory must override NVD: %+v", res.Findings)
	}
	if res.Coverage.ExcludedCVEs != 1 {
		t.Fatalf("coverage: %+v", res.Coverage)
	}
}

func TestMissingVersionSkipped(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	now := time.Now().UTC()
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	pkg := chromePkg("")
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(pkg))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("no version → no findings: %+v", res.Findings)
	}
	if res.Coverage.Skipped != 1 {
		t.Fatalf("version-less application must be skipped visibly: %+v", res.Coverage)
	}
}

func TestNoNVDIntelligenceIsALimitation(t *testing.T) {
	db := openDB(t) // no sync recorded
	a := &Assessor{DB: db, Now: time.Now}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("120.0.6099.109")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("no findings without intelligence: %+v", res.Findings)
	}
	found := false
	for _, l := range res.Limitations {
		if contains(l, "NOT evaluated") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing-intelligence limitation required: %v", res.Limitations)
	}
	if res.Coverage.Evaluated != 0 {
		t.Fatalf("nothing was evaluated: %+v", res.Coverage)
	}
}

func TestEvalCacheReuse(t *testing.T) {
	db := openDB(t)
	seedChromeCVE(t, db)
	now := time.Now().UTC()
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	inv := windowsInventory(chromePkg("120.0.6099.109"))
	if _, err := a.Assess(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	var verdict string
	if err := db.QueryRow(`SELECT verdict FROM nvd_eval_cache WHERE cve_id = ?`, "CVE-2024-0519").Scan(&verdict); err != nil || verdict != "vulnerable" {
		t.Fatalf("eval cache: %q %v", verdict, err)
	}
	// A second scan with the same inputs reuses the cached verdict.
	res2, err := a.Assess(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Findings) != 1 {
		t.Fatalf("cached run must produce the same findings: %+v", res2.Findings)
	}
}

func TestEvalCacheInvalidationAndTTLPreventStaleVerdicts(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	seedChromeCVE(t, db)
	now := time.Now().UTC()
	_, _ = nvd.NewStore(db).RecordSyncStart(ctx, "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(ctx, 1, "ok", 1, 1, 0, 0, "", now)
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	inv := windowsInventory(chromePkg("120.0.6099.109"))
	if res, err := a.Assess(ctx, inv); err != nil || len(res.Findings) != 1 {
		t.Fatalf("baseline assessment: findings=%d err=%v", len(res.Findings), err)
	}

	// A sync that rejects the CVE must invalidate the cached vulnerable verdict;
	// checking rejected status before cache reuse also protects legacy rows.
	if _, _, err := nvd.NewStore(db).SaveCVEs(ctx, []nvd.Record{{
		ID: "CVE-2024-0519", Status: "Rejected", Description: "withdrawn",
	}}, now); err != nil {
		t.Fatal(err)
	}
	if res, err := a.Assess(ctx, inv); err != nil || len(res.Findings) != 0 {
		t.Fatalf("rejected CVE must not be reported from cache: findings=%d err=%v", len(res.Findings), err)
	}

	// Re-seed a vulnerable record and verify the TTL expires a cached verdict when
	// the stored configuration changes without going through SaveCVEs.
	seedChromeCVE(t, db)
	if res, err := a.Assess(ctx, inv); err != nil || len(res.Findings) != 1 {
		t.Fatalf("second baseline: findings=%d err=%v", len(res.Findings), err)
	}
	if _, err := db.Exec(`UPDATE nvd_cves SET configs='[]' WHERE id='CVE-2024-0519'`); err != nil {
		t.Fatal(err)
	}
	// Within the TTL the cache still answers; past it the new record is evaluated.
	now = now.Add(25 * time.Hour)
	if res, err := a.Assess(ctx, inv); err != nil || len(res.Findings) != 0 {
		t.Fatalf("expired cache must re-evaluate: findings=%d err=%v", len(res.Findings), err)
	}
}

func TestDotNetFrameworksAreCandidates(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*", Vulnerable: true,
		Range: cpe.Range{EndExcluding: "8.0.7"},
	}}}
	rec := nvd.Record{ID: "CVE-2024-38095", Status: "Analyzed", Description: ".NET DoS.",
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	inv := windowsInventory()
	inv.Windows.DotNet = []string{"Microsoft.NETCore.App 8.0.6"}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnerabilityID != "CVE-2024-38095" {
		t.Fatalf(".NET shared frameworks must be evaluated: %+v", res.Findings)
	}
}

func TestOSIdentities(t *testing.T) {
	inv := windowsInventory()
	inv.Windows.Build = "10.0.22631.3155"
	ids := OSIdentities(inv)
	if len(ids) != 2 || ids[0].Product != "windows_11" || ids[1].Product != "windows" {
		t.Fatalf("windows 11 identities: %+v", ids)
	}
	inv.Windows.Build = "10.0.19045.0"
	ids = OSIdentities(inv)
	if ids[0].Product != "windows_10" {
		t.Fatalf("windows 10 identity: %+v", ids)
	}
	inv2 := model.Inventory{Asset: model.Asset{OS: "Ubuntu", DistroID: "ubuntu"}}
	ids2 := OSIdentities(inv2)
	if len(ids2) == 0 || ids2[0].Vendor != "canonical" {
		t.Fatalf("ubuntu identity: %+v", ids2)
	}
}

func TestIsAppCandidate(t *testing.T) {
	if !IsAppCandidate(model.Package{Ecosystem: "Windows"}) ||
		!IsAppCandidate(model.Package{Ecosystem: "Homebrew"}) ||
		!IsAppCandidate(model.Package{Ecosystem: "unknown"}) {
		t.Fatal("windows/homebrew/unknown must be app candidates")
	}
	if IsAppCandidate(model.Package{Ecosystem: "Ubuntu:24.04:LTS"}) ||
		IsAppCandidate(model.Package{Ecosystem: "PyPI"}) ||
		IsAppCandidate(model.Package{Ecosystem: "npm"}) {
		t.Fatal("OSV-covered ecosystems must stay with the distribution engine")
	}
}

func TestVendorAdvisoryIndex(t *testing.T) {
	adv, ok := DefaultVendorAdvisories.For("CVE-2024-0519", "google", "chrome")
	if !ok || adv.FixedVersion != "120.0.6099.224" || adv.URL == "" {
		t.Fatalf("chrome advisory: %+v %v", adv, ok)
	}
	if _, ok := DefaultVendorAdvisories.For("CVE-2024-0519", "mozilla", "firefox"); ok {
		t.Fatal("vendor mismatch must not match")
	}
	if _, err := LoadVendorAdvisories([]byte(`{"schema_version": 2}`)); err == nil {
		t.Fatal("bad schema must fail")
	}
	if _, err := LoadVendorAdvisories([]byte(`{"schema_version": 1, "advisories": [{"cve": ""}]}`)); err == nil {
		t.Fatal("advisory without CVE must fail")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

var _ = json.Marshal // keep encoding/json for future evidence serialization checks
var _ = fmt.Sprintf

func edgeAppxPackage(version string) model.Package {
	return model.Package{
		Name: "Microsoft.MicrosoftEdge.Stable", Version: version,
		Ecosystem: model.EcosystemWindows, Source: model.OriginAppx, Manager: "appx",
		Vendor: "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
	}
}

func TestModernEdgeDoesNotMatchLegacyEdgeHTMLWildcard(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-legacy", Vulnerable: true,
	}}}
	rec := nvd.Record{ID: "CVE-2016-7202", Status: "Analyzed",
		Description: "The scripting engines in Microsoft Internet Explorer 9 through 11 and Microsoft Edge allow remote attackers to execute arbitrary code.",
		Configs:     []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	pkg := edgeAppxPackage("159.0.4402.55")
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(pkg))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.VulnerabilityID == "CVE-2016-7202" {
			t.Fatalf("modern Chromium Edge must not match unbounded legacy EdgeHTML CPE: %+v", f)
		}
	}
	// The assessment must attribute findings to the host, never the Appx package.
	res2 := res
	for _, f := range res2.Findings {
		if f.Asset != "win-test" {
			t.Fatalf("application finding asset = %q, want host win-test", f.Asset)
		}
	}
}

func TestModernEdgeChromiumFindingUsesHostAndDirectProduct(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-modern", Vulnerable: true,
		Range: cpe.Range{EndExcluding: "160.0.0.0"},
	}}}
	rec := nvd.Record{ID: "CVE-2026-9999", Status: "Analyzed", Description: "Modern Edge issue.",
		Metrics: []nvd.CVSSMetric{{Version: "3.1", Score: 8.1, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", Severity: "high", Type: "Primary"}},
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(edgeAppxPackage("159.0.4402.55")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnerabilityID != "CVE-2026-9999" {
		t.Fatalf("modern Edge finding = %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Asset != "win-test" {
		t.Fatalf("asset = %q, want host win-test", f.Asset)
	}
	if f.Product != "microsoft/edge_chromium" || f.Affected != model.ApplicabilityConfirmed || f.Confidence != model.ConfidenceHigh {
		t.Fatalf("modern Edge finding attribution: %+v", f)
	}
}

func TestLegacyEdgeVersionStillMatchesLegacyCVE(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", Vulnerable: true,
	}}}
	rec := nvd.Record{ID: "CVE-2016-7202", Status: "Analyzed", Description: "Legacy Edge scripting engine.",
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	pkg := model.Package{Name: "Microsoft Edge", Version: "44.18362.449.0",
		Ecosystem: model.EcosystemWindows, Source: model.OriginManifest, Vendor: "Microsoft Corporation"}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(pkg))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnerabilityID != "CVE-2016-7202" {
		t.Fatalf("legacy EdgeHTML finding must remain: %+v", res.Findings)
	}
}

func TestEdgeWebView2AndSystemWebViewHostAreNotEdge(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", Vulnerable: true,
	}}}
	rec := nvd.Record{ID: "CVE-2020-16009", Status: "Analyzed", Description: "Edge issue.",
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)

	wv := model.Package{Name: "Microsoft Edge WebView2 Runtime", Version: "159.0.4402.55",
		Ecosystem: model.EcosystemWindows, Source: model.OriginManifest, Vendor: "Microsoft Corporation"}
	host := model.Package{Name: "Microsoft.Win32WebViewHost", Version: "10.0.22621.1",
		Ecosystem: model.EcosystemWindows, Source: model.OriginAppx, Manager: "appx",
		Vendor: "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(wv, host))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.VulnerabilityID == "CVE-2020-16009" && (f.Product == "microsoft/edge" || f.Product == "microsoft/edge_chromium") {
			t.Fatalf("WebView2/system host must not be attributed to Edge: %+v", f)
		}
	}
}

func TestDuplicateEdgeInventoryProducesOneFinding(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*", Vulnerable: true,
		Range: cpe.Range{EndExcluding: "160.0.0.0"},
	}}}
	rec := nvd.Record{ID: "CVE-2026-9999", Status: "Analyzed", Description: "Modern Edge issue.",
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)
	// Same package observed through appx and registry must not duplicate a finding.
	appx := edgeAppxPackage("159.0.4402.55")
	dup := model.Package{Name: "Microsoft Edge", Version: "159.0.4402.55",
		Ecosystem: model.EcosystemWindows, Source: model.OriginManifest, Vendor: "Microsoft Corporation"}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(appx, dup))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range res.Findings {
		if f.VulnerabilityID == "CVE-2026-9999" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("duplicate Edge inventory produced %d findings: %+v", count, res.Findings)
	}
}

func TestEvalCacheHitStillAppliesVendorOverride(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	now := time.Now().UTC()
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-1",
		Vulnerable: true, Range: cpe.Range{EndExcluding: "120.0.6099.300"},
	}}}
	rec := nvd.Record{
		ID: "CVE-2024-0519", Status: "Analyzed", Description: "Chrome range fixture.",
		Metrics: []nvd.CVSSMetric{{Version: "3.1", Score: 8.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", Severity: "high", Type: "Primary"}},
		Configs: []cpe.Node{cfg},
	}
	if _, _, err := nvd.NewStore(db).SaveCVEs(ctx, []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(ctx, "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(ctx, 1, "ok", 1, 1, 0, 0, "", now)

	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	inv := windowsInventory(chromePkg("120.0.6099.224"))
	res, err := a.Assess(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("vendor override should suppress the NVD range match: %+v", res.Findings)
	}
	// Simulate a stale/tampered cached 'vulnerable' verdict with the same scope
	// and CVE record. The cache hit must still rebuild the finding and apply the
	// authoritative vendor override rather than returning the cached verdict.
	if _, err := db.Exec(`UPDATE nvd_eval_cache SET verdict='vulnerable' WHERE cve_id='CVE-2024-0519'`); err != nil {
		t.Fatal(err)
	}
	res, err = a.Assess(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("cache hit bypassed vendor override: %+v", res.Findings)
	}
}

func TestEdgeChromiumCandidateRetrievalIncludesBoundedEdgeProduct(t *testing.T) {
	db := openDB(t)
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{{
		Criteria: "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-edge-bounded",
		Vulnerable: true, Range: cpe.Range{EndExcluding: "160.0.0.0"},
	}}}
	rec := nvd.Record{ID: "CVE-2026-9011", Status: "Analyzed", Description: "Chromium Edge issue recorded under legacy product.",
		Metrics: []nvd.CVSSMetric{{Version: "3.1", Score: 8.1, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", Severity: "high", Type: "Primary"}},
		Configs: []cpe.Node{cfg}}
	now := time.Now().UTC()
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(edgeAppxPackage("159.0.4402.55")))
	if err != nil {
		t.Fatal(err)
	}
	f := findingForCVE(res.Findings, "CVE-2026-9011")
	if f == nil {
		t.Fatalf("bounded microsoft:edge CVE was not retrieved for edge_chromium: %+v", res.Findings)
	}
	if f.Product != "microsoft/edge_chromium" || f.Affected != model.ApplicabilityConfirmed {
		t.Fatalf("edge alias finding attribution = %+v", f)
	}
}

func TestWindowsOSAndAppConfigurationMatchesVersionedRelease(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name       string
		osCriteria string
		product    string
		release    string
		build      string
	}{
		{"Windows 11 24H2", "cpe:2.3:o:microsoft:windows_11:24h2:*:*:*:*:*:*:*", "Windows 11 Pro", "24H2", "10.0.26100.1000"},
		{"Windows 10 22H2", "cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*", "Windows 10 Pro", "22H2", "10.0.19045.1000"},
		{"Server 2022", "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*", "Windows Server 2022", "", "10.0.20348.1000"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := openDB(t)
			cveID := fmt.Sprintf("CVE-2026-910%d", i)
			cfg := cpe.Node{Operator: "AND", Matches: []cpe.Match{
				{Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-app",
					Vulnerable: true, Range: cpe.Range{EndExcluding: "120.0.6099.224"}},
				{Criteria: tc.osCriteria, MatchCriteriaID: "mc-os", Vulnerable: true},
			}}
			rec := nvd.Record{ID: cveID, Status: "Analyzed", Description: "Chrome on Windows.",
				Configs: []cpe.Node{cfg}}
			if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
				t.Fatal(err)
			}
			_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
			_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)
			inv := windowsInventory(chromePkg("120.0.6099.109"))
			inv.Windows.Product = tc.product
			inv.Windows.DisplayVersion = tc.release
			inv.Windows.Build = tc.build
			a := &Assessor{DB: db, Now: func() time.Time { return now }}
			res, err := a.Assess(context.Background(), inv)
			if err != nil {
				t.Fatal(err)
			}
			if findingForCVE(res.Findings, cveID) == nil {
				t.Fatalf("AND configuration with %s did not match %s: findings=%+v", tc.osCriteria, tc.name, res.Findings)
			}
		})
	}
}

func TestOSIdentitiesCarryReleaseAndServerAliases(t *testing.T) {
	inv := windowsInventory()
	inv.Windows.DisplayVersion = "24H2"
	inv.Windows.Build = "10.0.26100.1000"
	ids := OSIdentities(inv)
	if len(ids) == 0 || ids[0].Product != "windows_11" || ids[0].Version != "24h2" {
		t.Fatalf("windows 11 24h2 identity = %+v", ids)
	}
	// Release is derived from the build when DisplayVersion is missing.
	inv.Windows.DisplayVersion = ""
	ids = OSIdentities(inv)
	if len(ids) == 0 || ids[0].Version != "24h2" {
		t.Fatalf("derived release identity = %+v", ids)
	}
	inv.Windows.Product = "Windows Server 2022"
	inv.Windows.Build = "10.0.20348.1000"
	ids = OSIdentities(inv)
	if len(ids) == 0 || ids[0].Product != "windows_server_2022" {
		t.Fatalf("server 2022 identity = %+v", ids)
	}
}

func TestFixedVersionUsesSemanticOrdering(t *testing.T) {
	now := time.Now().UTC()
	db := openDB(t)
	cfg := []cpe.Node{
		{Operator: "OR", Matches: []cpe.Match{{
			Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-vuln",
			Vulnerable: true, Range: cpe.Range{EndExcluding: "121.0.0.0"},
		}}},
		{Operator: "OR", Matches: []cpe.Match{
			{Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-fix-9",
				Vulnerable: false, Range: cpe.Range{StartIncluding: "120.0.9"}},
			{Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", MatchCriteriaID: "mc-fix-10",
				Vulnerable: false, Range: cpe.Range{StartIncluding: "120.0.10"}},
		}},
	}
	rec := nvd.Record{ID: "CVE-2026-9012", Status: "Analyzed", Description: "Chrome fixed version ordering.",
		Configs: cfg}
	if _, _, err := nvd.NewStore(db).SaveCVEs(context.Background(), []nvd.Record{rec}, now); err != nil {
		t.Fatal(err)
	}
	_, _ = nvd.NewStore(db).RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = nvd.NewStore(db).RecordSyncFinish(context.Background(), 1, "ok", 1, 1, 0, 0, "", now)
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), windowsInventory(chromePkg("120.0.20")))
	if err != nil {
		t.Fatal(err)
	}
	f := findingForCVE(res.Findings, "CVE-2026-9012")
	if f == nil {
		t.Fatalf("expected finding, got %+v", res.Findings)
	}
	if f.FixedVersion != "120.0.10" {
		t.Fatalf("fixed version = %q, want semantic newest 120.0.10", f.FixedVersion)
	}
	if !strings.Contains(f.Remediation, "120.0.10") || strings.Contains(f.Remediation, "120.0.9") {
		t.Fatalf("remediation recommends wrong version: %q", f.Remediation)
	}
}

func findingForCVE(findings []model.Finding, id string) *model.Finding {
	for i := range findings {
		if findings[i].VulnerabilityID == id {
			return &findings[i]
		}
	}
	return nil
}

func TestVendorOnlyMappingFallsBackToCPEDictionary(t *testing.T) {
	db := openDB(t)
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO nvd_cpes (cpe23, vendor, product, version, deprecated)
		VALUES ('cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*','acme','widget','1.0',0)`); err != nil {
		t.Fatal(err)
	}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	m := a.resolveMapping(context.Background(), nvd.NewStore(db), norm.App{Name: "widget", Vendor: "acme", Product: ""})
	if m.vendor != "acme" || m.product != "widget" || m.method != "dictionary" {
		t.Fatalf("vendor-only mapping = %+v, want dictionary acme:widget", m)
	}
}

func TestDotNetFrameworkIsMappedAsItsOwnProduct(t *testing.T) {
	pkgs := dotnetFrameworks(&model.WindowsState{DotNet: []string{
		"NET Framework 4.x (533320)",
		"Microsoft.NETCore.App 8.0.6",
		"Microsoft.AspNetCore.App 8.0.6",
	}})
	if len(pkgs) != 3 {
		t.Fatalf("dotnet packages = %+v", pkgs)
	}
	if pkgs[0].Name != "Microsoft .NET Framework 4.8.1" || pkgs[0].Version != "4.8.1" || pkgs[0].Manager != "dotnet-framework" {
		t.Fatalf("framework mapping = %+v", pkgs[0])
	}
	if pkgs[1].Version != "8.0.6" || pkgs[2].Version != "8.0.6" {
		t.Fatalf("runtime mappings = %+v", pkgs)
	}
}
