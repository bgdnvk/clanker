package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

// postScopedReport uploads a report whose completeness is declared per scope.
func postScopedReport(t *testing.T, srv *Server, token, host, reportID string, finished time.Time, complete *bool, scopes map[string]model.ScopeCompleteness, findings []model.Finding) {
	t.Helper()
	rep := model.Report{
		SchemaVersion: "1",
		ReportID:      reportID,
		Metadata: model.ScanMetadata{
			ToolVersion: "test", StartedAt: finished.Add(-time.Minute), FinishedAt: &finished,
			Mode: "local", Host: host, Complete: complete, EvidenceCompleteness: scopes,
		},
		Findings: findings,
		Inventory: model.Inventory{
			Asset: model.Asset{Hostname: host},
		},
	}
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		t.Fatalf("marshal %s: %v", reportID, err)
	}
	if rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token)); rec.Code != 200 {
		t.Fatalf("report %s = %d: %s", reportID, rec.Code, rec.Body.String())
	}
}

func scopedFixtureFinding(asset, ecosystem, source, product, vuln string) model.Finding {
	return model.Finding{
		Asset: asset, Ecosystem: ecosystem, Source: source, Product: product,
		InstalledVersion: "1.0.0", VulnerabilityID: vuln, Severity: "high",
		Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
	}
}

// TestScopedAbsencesOnlyMoveCompleteEvidence: an incomplete Windows Update
// scope must not block resolutions supported by complete package/application
// evidence, and must not move Windows findings toward verification.
func TestScopedAbsencesOnlyMoveCompleteEvidence(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "win-scoped")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	allComplete := map[string]model.ScopeCompleteness{
		string(model.EvidenceScopePackages):       {Complete: true},
		string(model.EvidenceScopeWindowsUpdates): {Complete: true},
		string(model.EvidenceScopeApplications):   {Complete: true},
	}
	yes := true
	postScopedReport(t, srv, token, "win-scoped", "SCAN-SCOPE-1", base, &yes, allComplete, []model.Finding{
		scopedFixtureFinding("win-scoped", "Ubuntu:24.04", "Ubuntu", "openssl", "CVE-2026-7001"),
		scopedFixtureFinding("win-scoped", "Windows", "Microsoft Security Update Guide", "Windows", "CVE-2026-7002"),
		scopedFixtureFinding("win-scoped", "Windows", "NVD", "google/chrome", "CVE-2026-7003"),
	})

	no := false
	mixed := map[string]model.ScopeCompleteness{
		string(model.EvidenceScopePackages):       {Complete: true},
		string(model.EvidenceScopeWindowsUpdates): {Complete: false, Reasons: []string{"the Windows Update Agent did not run"}},
		string(model.EvidenceScopeApplications):   {Complete: true},
	}
	postScopedReport(t, srv, token, "win-scoped", "SCAN-SCOPE-2", base.Add(24*time.Hour), &no, mixed, nil)

	var list struct {
		Items []struct {
			ID              string `json:"id"`
			VulnerabilityID string `json:"vulnerability_id"`
			State           string `json:"state"`
			EvidenceScope   string `json:"evidence_scope"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=win-scoped", &list)
	states := map[string]string{}
	scopes := map[string]string{}
	ids := map[string]string{}
	for _, it := range list.Items {
		states[it.VulnerabilityID] = it.State
		scopes[it.VulnerabilityID] = it.EvidenceScope
		ids[it.VulnerabilityID] = it.ID
	}
	if states["CVE-2026-7001"] != "pending_verification" {
		t.Fatalf("package item must move to pending verification, got %q (all=%v)", states["CVE-2026-7001"], states)
	}
	if states["CVE-2026-7003"] != "pending_verification" {
		t.Fatalf("application item must move to pending verification, got %q (all=%v)", states["CVE-2026-7003"], states)
	}
	if states["CVE-2026-7002"] == "pending_verification" || states["CVE-2026-7002"] == "resolved" {
		t.Fatalf("Windows item must stay open when Windows evidence is incomplete, got %q", states["CVE-2026-7002"])
	}
	if scopes["CVE-2026-7001"] != string(model.EvidenceScopePackages) ||
		scopes["CVE-2026-7002"] != string(model.EvidenceScopeWindowsUpdates) ||
		scopes["CVE-2026-7003"] != string(model.EvidenceScopeApplications) {
		t.Fatalf("item evidence scopes were not recorded: %v", scopes)
	}

	// Manual verification of the package and application items succeeds against
	// the mixed-completeness report: their scopes are complete.
	for _, vuln := range []string{"CVE-2026-7001", "CVE-2026-7003"} {
		rec := request(t, srv.Handler(), "POST", "/api/remediation/"+ids[vuln]+"/verify",
			`{"report_id":"SCAN-SCOPE-2"}`, dash())
		if rec.Code != 200 {
			t.Fatalf("verify %s = %d: %s", vuln, rec.Code, rec.Body.String())
		}
	}

	// The Windows item is still open; move it to applied and try to verify it
	// with the report whose Windows scope failed. It must be rejected.
	winID := ids["CVE-2026-7002"]
	for _, state := range []string{"in_progress", "remediation_applied"} {
		rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+winID,
			`{"state":"`+state+`"}`, dash())
		if rec.Code != 200 {
			t.Fatalf("patch %s = %d: %s", state, rec.Code, rec.Body.String())
		}
	}
	rec := request(t, srv.Handler(), "POST", "/api/remediation/"+winID+"/verify",
		`{"report_id":"SCAN-SCOPE-2"}`, dash())
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "verification_report_incomplete") ||
		!strings.Contains(rec.Body.String(), "windows_updates") {
		t.Fatalf("verifying Windows item against incomplete Windows evidence = %d %s", rec.Code, rec.Body.String())
	}
}

// TestManualVerificationRejectsMissingScope: a scoped report that records no
// completeness for the item's scope must not support verification, even if the
// overall report claims complete.
func TestManualVerificationRejectsMissingScope(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "app-missing")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	yes := true
	scopes := map[string]model.ScopeCompleteness{
		string(model.EvidenceScopePackages):       {Complete: true},
		string(model.EvidenceScopeWindowsUpdates): {Complete: true},
	}
	postScopedReport(t, srv, token, "app-missing", "SCAN-MISS-1", base, &yes, scopes, []model.Finding{
		scopedFixtureFinding("app-missing", "Windows", "NVD", "google/chrome", "CVE-2026-7101"),
	})
	var list struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=app-missing", &list)
	if len(list.Items) != 1 {
		t.Fatalf("items = %+v", list.Items)
	}
	id := list.Items[0].ID
	for _, state := range []string{"in_progress", "remediation_applied"} {
		if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id,
			`{"state":"`+state+`"}`, dash()); rec.Code != 200 {
			t.Fatalf("patch %s = %d: %s", state, rec.Code, rec.Body.String())
		}
	}
	no := false
	postScopedReport(t, srv, token, "app-missing", "SCAN-MISS-2", base.Add(24*time.Hour), &no, scopes, nil)
	rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify",
		`{"report_id":"SCAN-MISS-2"}`, dash())
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "verification_report_incomplete") {
		t.Fatalf("verification without application evidence = %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Code    string `json:"code"`
		Message string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Code != "verification_report_incomplete" {
		t.Fatalf("error code = %q", body.Code)
	}
}

// TestScopedPartialReportPreservesPositiveFindings: a partial report still
// records findings it observed, including within its incomplete scope, while
// historical reports without scoped metadata stay conservative.
func TestScopedPartialReportPreservesPositiveFindings(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "partial-pos")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	no := false
	scopes := map[string]model.ScopeCompleteness{
		string(model.EvidenceScopePackages):       {Complete: true},
		string(model.EvidenceScopeWindowsUpdates): {Complete: false, Reasons: []string{"Windows Update Agent did not run"}},
	}
	postScopedReport(t, srv, token, "partial-pos", "SCAN-POS-1", base, &no, scopes, []model.Finding{
		scopedFixtureFinding("partial-pos", "Windows", "Microsoft Security Update Guide", "Windows", "CVE-2026-7201"),
	})
	var list struct {
		Items []struct {
			VulnerabilityID string `json:"vulnerability_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=partial-pos", &list)
	if len(list.Items) != 1 || list.Items[0].VulnerabilityID != "CVE-2026-7201" {
		t.Fatalf("positive finding from partial report was lost: %+v", list.Items)
	}
}
