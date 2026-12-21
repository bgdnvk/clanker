package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func TestActionableCountsAgreeAcrossOverviewAssetsAndReports(t *testing.T) {
	now := time.Now().UTC()
	confirmed := model.Finding{FindingID: "F1", VulnerabilityID: "CVE-2026-8101", Product: "openssl", InstalledVersion: "1", Ecosystem: "Ubuntu:24.04", Source: "Ubuntu", Severity: "critical", Affected: model.ApplicabilityConfirmed, CISAKEV: true, RiskScore: 9.5}
	probable := model.Finding{FindingID: "F2", VulnerabilityID: "CVE-2026-8102", Product: "curl", InstalledVersion: "1", Ecosystem: "Ubuntu:24.04", Source: "Ubuntu", Severity: "high", Affected: model.ApplicabilityProbable, RiskScore: 7.0}
	potential := model.Finding{FindingID: "F3", VulnerabilityID: "CVE-2026-8103", Product: "nginx", InstalledVersion: "1", Ecosystem: "Ubuntu:24.04", Source: "Ubuntu", Severity: "medium", Affected: model.ApplicabilityPotential, RiskScore: 5.0}
	needs := model.Finding{FindingID: "F4", VulnerabilityID: "CVE-2026-8104", Product: "bash", InstalledVersion: "1", Ecosystem: "Ubuntu:24.04", Source: "Ubuntu", Severity: "medium", Affected: model.ApplicabilityNeedsInvestigation, RiskScore: 4.0}
	notAffected := model.Finding{FindingID: "F5", VulnerabilityID: "CVE-2026-8105", Product: "zlib", InstalledVersion: "1", Ecosystem: "Ubuntu:24.04", Source: "Ubuntu", Severity: "low", Affected: model.ApplicabilityNotAffected, CISAKEV: true, RiskScore: 1.0}

	sum := report.Summarize([]model.Finding{confirmed, probable, potential, needs, notAffected})
	if sum.Total != 4 || sum.Actionable != 2 || sum.KEVCount != 1 {
		t.Fatalf("report summary = %+v, want total=4 actionable=2 kev=1", sum)
	}
	if sum.BySeverity["low"] != 0 || sum.NotAffected != 1 {
		t.Fatalf("not_affected leaked into severity summary: %+v", sum)
	}

	srv, _ := newTestServer(t)
	rep := model.Report{ReportID: "SCAN-P28", Metadata: model.ScanMetadata{Host: "host-p28", Mode: "local", StartedAt: now.Add(-time.Minute), FinishedAt: &now}}
	complete := true
	rep.Metadata.Complete = &complete
	rep.Findings = []model.Finding{confirmed, probable, potential, needs, notAffected}
	for i := range rep.Findings {
		rep.Findings[i].Asset = "host-p28"
		if rep.Findings[i].Severity == "critical" {
			rep.Findings[i].CISAKEV = true
		}
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	rec := model.RunRecord{ID: rep.ReportID, Host: "host-p28", StartedAt: now.Add(-time.Minute), FinishedAt: now, FindingCount: len(rep.Findings)}
	if err := srv.store.SaveRun(context.Background(), rec, raw); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.deriveReport(context.Background(), rep, "scan"); err != nil {
		t.Fatal(err)
	}

	var ov overviewResponse
	if r := request(t, srv.Handler(), "GET", "/api/overview", "", nil); r.Code != 200 {
		t.Fatalf("overview = %d: %s", r.Code, r.Body.String())
	} else {
		// use doJSON-like parse through helper
		if err := json.Unmarshal(r.Body.Bytes(), &ov); err != nil {
			t.Fatal(err)
		}
	}
	if ov.Metrics.Total != 4 || ov.Metrics.Actionable != 2 || ov.Metrics.KEV != 1 {
		t.Fatalf("overview metrics = %+v, want canonical total/actionable/kev = 4/2/1", ov.Metrics)
	}
	var assets struct {
		Items []assetRow `json:"items"`
	}
	if r := request(t, srv.Handler(), "GET", "/api/assets", "", nil); r.Code != 200 {
		t.Fatalf("assets = %d", r.Code)
	} else if err := json.Unmarshal(r.Body.Bytes(), &assets); err != nil {
		t.Fatal(err)
	}
	if len(assets.Items) != 1 || assets.Items[0].Findings != 4 || assets.Items[0].Actionable != 2 || assets.Items[0].KEV != 1 {
		t.Fatalf("asset row = %+v, want findings=4 actionable=2 kev=1", assets.Items)
	}
	var list vulnListResponse
	if r := request(t, srv.Handler(), "GET", "/api/vulnerabilities", "", nil); r.Code != 200 {
		t.Fatalf("vulnerabilities = %d", r.Code)
	} else if err := json.Unmarshal(r.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 4 || list.Facets.KEV != 1 {
		t.Fatalf("vulnerability list = total %d kev %d, want 4/1", list.Total, list.Facets.KEV)
	}
	// not_affected is still available explicitly for review.
	var withNA vulnListResponse
	if r := request(t, srv.Handler(), "GET", "/api/vulnerabilities?applicability=not_affected", "", nil); r.Code != 200 {
		t.Fatalf("not_affected list = %d", r.Code)
	} else if err := json.Unmarshal(r.Body.Bytes(), &withNA); err != nil {
		t.Fatal(err)
	}
	if withNA.Total != 1 || withNA.Items[0].Effective != string(model.ApplicabilityNotAffected) {
		t.Fatalf("not_affected explicit view = %+v", withNA)
	}
}
