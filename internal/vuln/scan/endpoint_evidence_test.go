package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/inventory"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

// TestScopedCompletenessAttributesFailuresToTheirEvidence pins the P0.2 rule:
// completeness is tracked per evidence scope. An incomplete Windows Update
// check leaves application/package conclusions eligible, while an incomplete
// application check blocks only application conclusions. The overall verdict
// remains the conjunction for backward compatibility.
func TestScopedCompletenessAttributesFailuresToTheirEvidence(t *testing.T) {
	scopes := map[string]model.ScopeCompleteness{
		string(model.EvidenceScopePackages):       {Complete: true},
		string(model.EvidenceScopeApplications):   {Complete: true},
		string(model.EvidenceScopeWindowsUpdates): {Complete: false, Reasons: []string{"the Windows Update Agent did not run"}},
	}
	rep := model.Report{}
	applyCompleteness(&rep, scopes)
	if rep.Metadata.Complete == nil || *rep.Metadata.Complete {
		t.Fatal("overall verdict must remain incomplete when one required scope failed")
	}
	if !rep.Metadata.ScopeComplete(model.EvidenceScopePackages) {
		t.Fatal("complete package scope must stay usable")
	}
	if !rep.Metadata.ScopeComplete(model.EvidenceScopeApplications) {
		t.Fatal("complete application scope must stay usable")
	}
	if rep.Metadata.ScopeComplete(model.EvidenceScopeWindowsUpdates) {
		t.Fatal("incomplete Windows Update scope must not support a conclusion")
	}
	if len(rep.Metadata.IncompleteReasons) == 0 || !strings.Contains(strings.Join(rep.Metadata.IncompleteReasons, " | "), "Windows Update Agent") {
		t.Fatalf("overall reasons lost the scope failure: %v", rep.Metadata.IncompleteReasons)
	}
}

func TestScopedCompletenessRejectsMissingScopeAndLegacyStaysConservative(t *testing.T) {
	scoped := model.ScanMetadata{
		Complete: ptrBool(false),
		EvidenceCompleteness: map[string]model.ScopeCompleteness{
			string(model.EvidenceScopePackages): {Complete: true},
		},
	}
	if ok, reasons := scoped.ScopeVerdict(model.EvidenceScopeApplications); ok || len(reasons) == 0 {
		t.Fatalf("a scope missing from a scoped report must not be treated as complete: ok=%v reasons=%v", ok, reasons)
	}
	if !scoped.ScopeComplete(model.EvidenceScopePackages) {
		t.Fatal("recorded complete scope must be usable even when the overall report is incomplete")
	}

	// Historical reports without scoped metadata fall back to the whole-report
	// verdict. Complete=true remains compatible; Complete=nil proves nothing.
	legacyComplete := model.ScanMetadata{Complete: ptrBool(true)}
	if !legacyComplete.ScopeComplete(model.EvidenceScopePackages) {
		t.Fatal("legacy complete report must keep supporting conclusions")
	}
	legacyUnknown := model.ScanMetadata{}
	if legacyUnknown.ScopeComplete(model.EvidenceScopePackages) {
		t.Fatal("legacy report without a coverage verdict must not support conclusions")
	}
	if ok, reasons := legacyUnknown.ScopeVerdict(model.EvidenceScopeWindowsUpdates); ok || len(reasons) == 0 {
		t.Fatalf("legacy report without verdict must explain refusal: ok=%v reasons=%v", ok, reasons)
	}
}

// TestDeltaAppliesOnlyCompleteScopes proves mixed-completeness deltas keep
// positive observations and new findings but only report resolutions whose
// previous evidence scope is complete in the current report.
func TestDeltaAppliesOnlyCompleteScopes(t *testing.T) {
	makeFinding := func(product, ecosystem, source, vuln string) model.Finding {
		return model.Finding{
			VulnerabilityID: vuln, Product: product, InstalledVersion: "1.0",
			Ecosystem: ecosystem, Source: source, Severity: "high",
			Affected: model.ApplicabilityConfirmed,
		}
	}
	packageFinding := makeFinding("openssl", "Ubuntu:24.04", "Ubuntu", "CVE-2026-0001")
	windowsFinding := makeFinding("Windows", "Windows", "Microsoft Security Update Guide", "CVE-2026-0002")
	keptFinding := makeFinding("curl", "Ubuntu:24.04", "Ubuntu", "CVE-2026-0003")

	prev := &model.RunRecord{
		ID:         "SCAN-PREV",
		FindingIDs: report.FindingFingerprints([]model.Finding{packageFinding, windowsFinding, keptFinding}),
		FindingScopes: map[string]string{
			model.FindingFingerprint(packageFinding): string(model.EvidenceScopePackages),
			model.FindingFingerprint(windowsFinding): string(model.EvidenceScopeWindowsUpdates),
			model.FindingFingerprint(keptFinding):    string(model.EvidenceScopePackages),
		},
	}
	scopes := map[string]model.ScopeCompleteness{
		string(model.EvidenceScopePackages):       {Complete: true},
		string(model.EvidenceScopeWindowsUpdates): {Complete: false, Reasons: []string{"the Windows Update Agent did not run"}},
	}
	rep := report.Build(report.BuildOptions{
		Mode:                 "local",
		Inventory:            model.Inventory{Asset: model.Asset{Hostname: "host1"}},
		Findings:             []model.Finding{keptFinding},
		Previous:             prev,
		EvidenceCompleteness: scopes,
		ReportID:             "SCAN-NEW",
	})
	if rep.Delta == nil {
		t.Fatal("delta missing")
	}
	if len(rep.Delta.ResolvedFindings) != 1 || rep.Delta.ResolvedFindings[0] != model.FindingFingerprint(packageFinding) {
		t.Fatalf("resolutions = %v, want only the complete package scope finding", rep.Delta.ResolvedFindings)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].VulnerabilityID != keptFinding.VulnerabilityID {
		t.Fatalf("positive finding in a partial report was not preserved: %+v", rep.Findings)
	}
}

// TestWindowsFailureLeavesApplicationAndPackageScopesUsable runs a real
// offline scan against a Windows fixture whose Update Agent failed but whose
// package assessment is complete. Overall completeness stays false, while the
// package scope remains complete.
func TestWindowsFailureLeavesApplicationAndPackageScopesUsable(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "intel.db")
	seedCache(t, cache)
	res, err := Run(context.Background(), Options{
		Root:       fixtureRoot(t, true),
		CachePath:  cache,
		Offline:    true,
		SkipRender: true,
		Collectors: []inventory.Collector{&inventory.OSPackageCollector{}, wuaFailureWindowsCollector{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Report.Metadata.Complete == nil || *res.Report.Metadata.Complete {
		t.Fatal("a Windows host whose Update Agent failed must not be overall complete")
	}
	if !res.Report.Metadata.ScopeComplete(model.EvidenceScopePackages) {
		t.Fatalf("package evidence should remain complete: %+v", res.Report.Metadata.EvidenceCompleteness)
	}
	if res.Report.Metadata.ScopeComplete(model.EvidenceScopeWindowsUpdates) {
		t.Fatalf("Windows Update evidence must be incomplete: %+v", res.Report.Metadata.EvidenceCompleteness)
	}
	if len(res.Report.Findings) == 0 {
		t.Fatal("positive findings from a partial report must be preserved")
	}
	store, err := intel.OpenStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	prev, err := store.PreviousRun(context.Background(), res.Report.Metadata.Host, "")
	if err != nil || prev == nil || len(prev.FindingScopes) == 0 {
		t.Fatalf("run record must persist finding scopes for later deltas: %+v %v", prev, err)
	}
}

type wuaFailureWindowsCollector struct{}

func (wuaFailureWindowsCollector) Name() string { return "windows_wua_failure" }

func (wuaFailureWindowsCollector) Collect(context.Context, inventory.Options) ([]model.Package, error) {
	return nil, nil
}

func (wuaFailureWindowsCollector) CollectState(context.Context, inventory.Options) (model.WindowsState, error) {
	return model.WindowsState{
		Product: "Windows 11 Pro", DisplayVersion: "23H2", Build: "10.0.22631.3155",
		WUAStatus: "failed: service unavailable",
	}, nil
}

func ptrBool(v bool) *bool { return &v }
