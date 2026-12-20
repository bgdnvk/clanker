package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func derivationFinding(host, cve string) model.Finding {
	return model.Finding{
		FindingID: "F-" + cve, Asset: host, Ecosystem: "Ubuntu:24.04", Product: "openssl",
		InstalledVersion: "1.0.0", VulnerabilityID: cve, Severity: "high",
		Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
		FixedVersion: "1.0.1", Remediation: "upgrade openssl",
	}
}

func derivationReport(host, id string, at time.Time, findings []model.Finding) []byte {
	complete := true
	rep := model.Report{
		SchemaVersion: "1.0", ReportID: id,
		Metadata: model.ScanMetadata{
			ToolVersion: "1.0", StartedAt: at.Add(-time.Minute), FinishedAt: &at,
			Mode: "local", Host: host, Complete: &complete,
		},
		Inventory: model.Inventory{Asset: model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04"}},
		Findings:  findings,
	}
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		panic(err)
	}
	return payload
}

func TestDerivationFailureIsVisibleAndDuplicateUploadRepairsIdempotently(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	srv := trendServerAt(t, &now, "")
	t.Cleanup(func() { srv.Close() })
	_, token := enrollAgent(t, srv, "web01")
	payload := derivationReport("web01", "SCAN-DER-1", now, []model.Finding{
		derivationFinding("web01", "CVE-2026-7001"),
	})
	// Inject a failure in the trend derivation after remediation reconciliation
	// has already succeeded. This exercises retry/idempotency for both stages.
	if _, err := srv.store.DB().Exec(`CREATE TRIGGER fail_snapshot BEFORE INSERT ON asset_vulnerability_snapshots BEGIN SELECT RAISE(ABORT, 'injected snapshot fault'); END`); err != nil {
		t.Fatal(err)
	}
	rec := request(t, srv.Handler(), http.MethodPost, "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("receipt response must remain accepted while derivation fails: %d %s", rec.Code, rec.Body.String())
	}
	var meta struct {
		Derivations struct {
			Pending   int    `json:"pending"`
			Failed    int    `json:"failed"`
			LastError string `json:"last_error"`
		} `json:"derivations"`
	}
	dashGet(t, srv.Handler(), "/api/meta", &meta)
	if meta.Derivations.Pending != 1 || meta.Derivations.Failed != 1 || !strings.Contains(meta.Derivations.LastError, "injected snapshot fault") {
		t.Fatalf("derivation failure not visible in meta: %+v", meta.Derivations)
	}
	var health map[string]any
	dashGet(t, srv.Handler(), "/api/health", &health)
	if health["status"] != "degraded" {
		t.Fatalf("health status = %v, want degraded while derivation failed", health["status"])
	}
	items, err := srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil || len(items) != 1 {
		t.Fatalf("remediation should have succeeded before snapshot failed: %+v %v", items, err)
	}
	snaps, err := srv.trends.List(context.Background(), "web01", nil, nil)
	if err != nil || len(snaps) != 0 {
		t.Fatalf("snapshot should be absent during injected failure: %+v %v", snaps, err)
	}
	if _, err := srv.store.DB().Exec(`DROP TRIGGER fail_snapshot`); err != nil {
		t.Fatal(err)
	}
	// Retrying the same upload repairs the missing derivation.
	rec = request(t, srv.Handler(), http.MethodPost, "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate repair upload = %d: %s", rec.Code, rec.Body.String())
	}
	dashGet(t, srv.Handler(), "/api/meta", &meta)
	if meta.Derivations.Pending != 0 || meta.Derivations.Failed != 0 {
		t.Fatalf("derivations still pending after repair: %+v", meta.Derivations)
	}
	snaps, err = srv.trends.List(context.Background(), "web01", nil, nil)
	if err != nil || len(snaps) != 1 || snaps[0].ScanID != "SCAN-DER-1" {
		t.Fatalf("repaired snapshot = %+v %v", snaps, err)
	}
	// Another duplicate must not duplicate remediation items or snapshots.
	rec = request(t, srv.Handler(), http.MethodPost, "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("third upload = %d: %s", rec.Code, rec.Body.String())
	}
	items, _ = srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	snaps, _ = srv.trends.List(context.Background(), "web01", nil, nil)
	if len(items) != 1 || len(snaps) != 1 {
		t.Fatalf("duplicate upload duplicated derived state: items=%d snaps=%d", len(items), len(snaps))
	}
}

func TestStartupRepairsUnfinishedDerivationAfterCrash(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	cachePath := filepath.Join(t.TempDir(), "intel.db")
	srv, err := New(Options{DisableBackgroundJobs: true, CachePath: cachePath, ToolVersion: "test-1.0", Token: "dash-token",
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	enrollAgent(t, srv, "web01")
	payload := derivationReport("web01", "SCAN-CRASH-1", now, []model.Finding{
		derivationFinding("web01", "CVE-2026-7002"),
	})
	// Simulate a crash immediately after the receipt commit: acceptReport
	// writes the run + derivation row atomically, but we never derive in srv.
	rec := model.RunRecord{
		ID: "SCAN-CRASH-1", Host: "web01", AgentID: "AGT-x", StartedAt: now.Add(-time.Minute), FinishedAt: now,
		FindingCount: 1,
	}
	// Get the actual agent id for the receipt update.
	list, err := srv.fleet.List(context.Background())
	if err != nil || len(list) != 1 {
		t.Fatalf("fleet list: %+v %v", list, err)
	}
	rec.AgentID = list[0].ID
	if _, _, err := srv.acceptReport(context.Background(), rec, payload); err != nil {
		t.Fatalf("acceptReport: %v", err)
	}
	// Confirm nothing was derived yet.
	if items, _ := srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy()); len(items) != 0 {
		t.Fatalf("unexpected pre-crash derivation: %+v", items)
	}
	srv.Close()
	// Restarting against the same cache repairs the pending report at startup.
	restarted, err := New(Options{DisableBackgroundJobs: true, CachePath: cachePath, ToolVersion: "test-1.0", Token: "dash-token",
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	items, err := restarted.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil || len(items) != 1 || items[0].VulnerabilityID != "CVE-2026-7002" {
		t.Fatalf("startup repair items = %+v %v", items, err)
	}
	snaps, err := restarted.trends.List(context.Background(), "web01", nil, nil)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("startup repair snapshots = %+v %v", snaps, err)
	}
	var meta struct {
		Derivations struct {
			Pending int `json:"pending"`
			Failed  int `json:"failed"`
		} `json:"derivations"`
	}
	dashGet(t, restarted.Handler(), "/api/meta", &meta)
	if meta.Derivations.Pending != 0 || meta.Derivations.Failed != 0 {
		t.Fatalf("derivation queue not drained after startup repair: %+v", meta.Derivations)
	}
}

func TestMaintenanceSweepRepairsPendingDerivations(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	srv := trendServerAt(t, &now, "")
	t.Cleanup(func() { srv.Close() })
	payload := derivationReport("web01", "SCAN-MAINT-1", now, []model.Finding{
		derivationFinding("web01", "CVE-2026-7003"),
	})
	var rep model.Report
	if err := json.Unmarshal(payload, &rep); err != nil {
		t.Fatal(err)
	}
	rec := model.RunRecord{ID: rep.ReportID, Host: "web01", StartedAt: now.Add(-time.Minute), FinishedAt: now, FindingCount: 1}
	if err := srv.store.SaveRun(context.Background(), rec, payload); err != nil {
		t.Fatal(err)
	}
	// Saved outside request handling: the outbox row is pending, not derived.
	var pending int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM report_derivations WHERE status <> 'done'`).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("pending derivations = %d err=%v", pending, err)
	}
	// Avoid a real feed refresh in this maintenance test.
	_ = srv.store.SetSetting(context.Background(), "feeds.last_refresh", time.Now().UTC().Format(time.RFC3339))
	srv.runMaintenance(context.Background())
	items, _ := srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	snaps, _ := srv.trends.List(context.Background(), "web01", nil, nil)
	if len(items) != 1 || len(snaps) != 1 {
		t.Fatalf("maintenance repair did not derive state: items=%d snaps=%d", len(items), len(snaps))
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM report_derivations WHERE status <> 'done'`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending after maintenance = %d err=%v", pending, err)
	}
}
