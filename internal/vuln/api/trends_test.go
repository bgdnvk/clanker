package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

func trendServerAt(t *testing.T, now *time.Time, cachePath string) *Server {
	t.Helper()
	if cachePath == "" {
		cachePath = filepath.Join(t.TempDir(), "intel.db")
	}
	srv, err := New(Options{
		DisableBackgroundJobs: true, CachePath: cachePath, ToolVersion: "test-1.0",
		Token: "dash-token", ReleaseBase: "https://example.invalid/releases/download/v1",
		Now: func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func trendFinding(host, cve, severity string) model.Finding {
	return model.Finding{
		FindingID: "FIX-" + cve, Asset: host, Ecosystem: "Ubuntu:24.04", Product: "openssl",
		InstalledVersion: "1.0.0", VulnerabilityID: cve, Severity: severity,
		Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
		FixedVersion: "1.0.1", Remediation: "upgrade openssl",
	}
}

func trendReport(host, id string, at time.Time, complete bool, findings []model.Finding, feeds []model.FeedState, tool string) []byte {
	flag := complete
	if tool == "" {
		tool = "test-1.0"
	}
	rep := model.Report{
		SchemaVersion: "1.0", ReportID: id,
		Metadata: model.ScanMetadata{
			ToolVersion: tool, StartedAt: at.Add(-time.Minute), FinishedAt: &at,
			Mode: "local", Host: host, Complete: &flag, FeedFreshness: feeds,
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

func uploadTrendReport(t *testing.T, srv *Server, host, token string, payload []byte) {
	t.Helper()
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("upload trend report = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestCompleteReportCreatesImmutableSnapshotAndDuplicateUploadIsIdempotent(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	srv := trendServerAt(t, &now, "")
	t.Cleanup(func() { srv.Close() })
	_, token := enrollAgent(t, srv, "web01")

	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	payload := trendReport("web01", "SCAN-TREND-1", t1, true, []model.Finding{
		trendFinding("web01", "CVE-1", "critical"),
		trendFinding("web01", "CVE-2", "high"),
		trendFinding("web01", "CVE-3", "medium"),
		trendFinding("web01", "CVE-4", "low"),
	}, nil, "1.0")
	uploadTrendReport(t, srv, "web01", token, payload)
	// Retried processing of the same report must not duplicate the snapshot.
	uploadTrendReport(t, srv, "web01", token, payload)
	// An incomplete report must never create a successful snapshot.
	uploadTrendReport(t, srv, "web01", token, trendReport("web01", "SCAN-TREND-INCOMPLETE", t1.Add(time.Hour), false,
		[]model.Finding{trendFinding("web01", "CVE-9", "high")}, nil, "1.0"))

	snaps, err := srv.trends.List(context.Background(), "web01", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 1 {
		t.Fatalf("snapshots = %d: %+v", len(snaps), snaps)
	}
	s := snaps[0]
	if s.ScanID != "SCAN-TREND-1" || s.Total != 4 || s.Critical != 1 || s.High != 1 || s.Medium != 1 || s.Low != 1 {
		t.Fatalf("snapshot counts = %+v", s)
	}
	if s.NewlyDetected != nil || s.Remediated != nil || s.NetChange != nil {
		t.Fatalf("first snapshot must not invent delta metrics: %+v", s)
	}
}

func TestTrendLifecycleReflectsRemediationAndReopen(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	srv := trendServerAt(t, &now, "")
	t.Cleanup(func() { srv.Close() })
	_, token := enrollAgent(t, srv, "web01")
	finding := trendFinding("web01", "CVE-2026-5001", "high")
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	uploadTrendReport(t, srv, "web01", token, trendReport("web01", "SCAN-T1", t1, true, []model.Finding{finding}, nil, "1.0"))

	// Finding disappears from a complete scan -> remediated diff, no reopen.
	t2 := t1.Add(24 * time.Hour)
	uploadTrendReport(t, srv, "web01", token, trendReport("web01", "SCAN-T2", t2, true, nil, nil, "1.0"))
	// Same finding reappears -> reconcile reopens the item and the snapshot records it.
	t3 := t2.Add(24 * time.Hour)
	p3 := trendReport("web01", "SCAN-T3", t3, true, []model.Finding{finding}, nil, "1.0")
	uploadTrendReport(t, srv, "web01", token, p3)
	uploadTrendReport(t, srv, "web01", token, p3) // retry must not duplicate

	snaps, err := srv.trends.List(context.Background(), "web01", nil, nil)
	if err != nil || len(snaps) != 3 {
		t.Fatalf("snapshots = %d, %v", len(snaps), err)
	}
	if snaps[1].Remediated == nil || *snaps[1].Remediated != 1 || snaps[1].NetChange == nil || *snaps[1].NetChange != -1 {
		t.Fatalf("remediation snapshot = %+v", snaps[1])
	}
	s3 := snaps[2]
	if s3.NewlyDetected == nil || *s3.NewlyDetected != 1 || s3.Remediated == nil || *s3.Remediated != 0 ||
		s3.NetChange == nil || *s3.NetChange != 1 || s3.Reopened == nil || *s3.Reopened != 1 {
		t.Fatalf("reopen snapshot = %+v", s3)
	}

	var out trendResponse
	rec := dashGet(t, srv.Handler(), "/api/assets/web01/vulnerability-trends?range=all", &out)
	if rec.Code != http.StatusOK {
		t.Fatalf("trend endpoint = %d: %s", rec.Code, rec.Body.String())
	}
	if len(out.Points) != 3 || out.Summary == nil {
		t.Fatalf("response = %+v", out)
	}
	if out.Summary.CurrentTotal != 1 || out.Summary.PeriodStartTotal != 1 || out.Summary.NetChange != 0 || out.Summary.Trend != "unchanged" {
		t.Fatalf("summary = %+v", out.Summary)
	}
	if out.Summary.NewlyDetected == nil || *out.Summary.NewlyDetected != 1 ||
		out.Summary.Remediated == nil || *out.Summary.Remediated != 1 ||
		out.Summary.Reopened == nil || *out.Summary.Reopened != 1 {
		t.Fatalf("summary lifecycle = %+v", out.Summary)
	}
}

func TestTrendEndpointRangesOrderingIsolationAuthAndContext(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	srv := trendServerAt(t, &now, "")
	t.Cleanup(func() { srv.Close() })
	ctx := context.Background()
	ptr := func(n int) *int { return &n }
	seed := func(asset, scan string, at time.Time, total int, fps []string, adv, tool string, reopened int) {
		t.Helper()
		in := trends.SnapshotInput{
			Asset: asset, ScanID: scan, CompletedAt: at, ScanStatus: trends.ScanStatusCompleted,
			AssessmentComplete: true, Total: total, Critical: total / 2, High: total - total/2,
			FindingFingerprints: fps, AdvisoryVersion: adv, ToolVersion: tool, DetectionPolicyVersion: "p1",
			Reopened: ptr(reopened), Source: trends.SourceScan,
		}
		if _, err := srv.trends.Record(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	old := now.AddDate(0, 0, -60)
	recent1 := now.AddDate(0, 0, -10)
	recent2 := now.AddDate(0, 0, -2)
	seed("web01", "SCAN-OLD", old, 10, []string{"a", "b"}, "A", "1.0", 0)
	seed("web01", "SCAN-R1", recent1, 6, []string{"b", "c"}, "A", "1.0", 0)
	seed("web01", "SCAN-R2", recent2, 4, []string{"b"}, "B", "2.0", 1)
	otherAt := recent1.Add(time.Hour)
	seed("web02", "SCAN-OTHER", otherAt, 9, []string{"z"}, "A", "1.0", 0)

	// Default range is last 30 days, chronological, asset-isolated.
	var out trendResponse
	rec := dashGet(t, srv.Handler(), "/api/assets/web01/vulnerability-trends", &out)
	if rec.Code != http.StatusOK {
		t.Fatalf("default trends = %d: %s", rec.Code, rec.Body.String())
	}
	if out.Range != "30d" || len(out.Points) != 2 || out.Points[0].ScanID != "SCAN-R1" || out.Points[1].ScanID != "SCAN-R2" {
		t.Fatalf("default range response = %+v", out)
	}
	if out.Summary == nil || out.Summary.PeriodStartTotal != 6 || out.Summary.CurrentTotal != 4 ||
		out.Summary.NetChange != -2 || out.Summary.PercentChange == nil || *out.Summary.PercentChange != -33.3 ||
		out.Summary.Trend != "improving" {
		t.Fatalf("summary = %+v", out.Summary)
	}
	if out.Summary.NewlyDetected == nil || *out.Summary.NewlyDetected != 1 ||
		out.Summary.Remediated == nil || *out.Summary.Remediated != 2 ||
		out.Summary.Reopened == nil || *out.Summary.Reopened != 1 {
		t.Fatalf("summary lifecycle = %+v", out.Summary)
	}
	if !out.Summary.AdvisoryChanged || !out.Summary.DetectionChanged ||
		!out.Points[1].AdvisoryChanged || !out.Points[1].DetectionChanged {
		t.Fatalf("context changes not surfaced: summary=%+v point=%+v", out.Summary, out.Points[1])
	}

	// All time includes the older scan; 7 days excludes the recent points; all ordering ascending.
	var all trendResponse
	dashGet(t, srv.Handler(), "/api/assets/web01/vulnerability-trends?range=all", &all)
	if len(all.Points) != 3 || all.Points[0].ScanID != "SCAN-OLD" || all.Summary == nil || all.Summary.PeriodStartTotal != 10 || all.Summary.CurrentTotal != 4 {
		t.Fatalf("all response = %+v", all)
	}
	var week trendResponse
	dashGet(t, srv.Handler(), "/api/assets/web01/vulnerability-trends?range=7d", &week)
	if len(week.Points) != 1 || week.Points[0].ScanID != "SCAN-R2" || week.Summary == nil || week.Summary.NetChange != 0 || week.Available.TotalSnapshots != 3 {
		t.Fatalf("7d response = %+v", week)
	}
	var weekOther trendResponse
	dashGet(t, srv.Handler(), "/api/assets/web02/vulnerability-trends?range=7d", &weekOther)
	if len(weekOther.Points) != 0 || weekOther.Summary != nil || weekOther.Available.TotalSnapshots != 1 {
		t.Fatalf("empty range response = %+v", weekOther)
	}

	// Asset isolation: web02 sees only its own snapshot.
	var other trendResponse
	dashGet(t, srv.Handler(), "/api/assets/web02/vulnerability-trends?range=all", &other)
	if len(other.Points) != 1 || other.Points[0].ScanID != "SCAN-OTHER" || other.Asset != "web02" {
		t.Fatalf("asset isolation failed: %+v", other)
	}

	// Authentication and validation.
	if rec := request(t, srv.Handler(), "GET", "/api/assets/web01/vulnerability-trends", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated trends = %d, want 401", rec.Code)
	}
	if rec := dashGet(t, srv.Handler(), "/api/assets/does-not-exist/vulnerability-trends", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown asset trends = %d, want 404", rec.Code)
	}
	if rec := dashGet(t, srv.Handler(), "/api/assets/web01/vulnerability-trends?range=yesterday", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid range = %d, want 400", rec.Code)
	}
}

func TestTrendsEmptyAndZeroVulnerabilityAndAuthorizedViewer(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	h := srv.Handler()
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, h, "victor", "another-long-password")
	ctx := context.Background()
	// Asset with only an incomplete assessment exists but has no successful trend points.
	now := clk.Now()
	incomplete := false
	rec := model.RunRecord{ID: "SCAN-BAD", Host: "incomplete-host", StartedAt: now, FinishedAt: now, Complete: &incomplete}
	recJSON, _ := json.Marshal(rec)
	repJSON, _ := json.Marshal(model.Report{SchemaVersion: "1.0", ReportID: "SCAN-BAD", Metadata: model.ScanMetadata{Host: "incomplete-host", Complete: &incomplete}})
	if _, err := srv.store.DB().Exec(`INSERT INTO runs VALUES (?,?,?,?,?,?)`, "SCAN-BAD", "incomplete-host", now.Format(time.RFC3339), now.Format(time.RFC3339), string(recJSON), string(repJSON)); err != nil {
		t.Fatal(err)
	}
	var empty trendResponse
	if code := withCookie(t, h, "GET", "/api/assets/incomplete-host/vulnerability-trends", "", viewer); code != http.StatusOK {
		t.Fatalf("viewer empty trends = %d", code)
	}
	req := httptest.NewRequest("GET", "/api/assets/incomplete-host/vulnerability-trends", nil)
	req.Header.Set("Cookie", viewer.Name+"="+viewer.Value)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if err := json.Unmarshal(res.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if len(empty.Points) != 0 || empty.Summary != nil || empty.Available.TotalSnapshots != 0 {
		t.Fatalf("empty response = %+v", empty)
	}

	// Zero-vulnerability complete assessment is a real snapshot, not an empty state.
	if _, err := srv.trends.Record(ctx, trends.SnapshotInput{
		Asset: "clean-host", ScanID: "SCAN-CLEAN", CompletedAt: now.Add(-time.Hour),
		ScanStatus: trends.ScanStatusCompleted, AssessmentComplete: true, Total: 0, Source: trends.SourceScan,
	}); err != nil {
		t.Fatal(err)
	}
	var clean trendResponse
	if code := withCookie(t, h, "GET", "/api/assets/clean-host/vulnerability-trends", "", viewer); code != http.StatusOK {
		t.Fatalf("viewer clean trends = %d", code)
	}
	req = httptest.NewRequest("GET", "/api/assets/clean-host/vulnerability-trends", nil)
	req.Header.Set("Cookie", viewer.Name+"="+viewer.Value)
	res = httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if err := json.Unmarshal(res.Body.Bytes(), &clean); err != nil {
		t.Fatal(err)
	}
	if len(clean.Points) != 1 || clean.Points[0].Total != 0 || clean.Summary == nil || clean.Summary.PercentChange != nil {
		t.Fatalf("zero-vulnerability response = %+v", clean)
	}
	// A failed/canceled scan job never enters trend history: no report, no snapshot.
	if strings.TrimSpace(clean.Summary.CurrentScanID) != "SCAN-CLEAN" {
		t.Fatalf("clean summary = %+v", clean.Summary)
	}
}

func TestFailedScanDoesNotCreateTrendSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	srv := trendServerAt(t, &now, "")
	t.Cleanup(func() { srv.Close() })
	srv.opts.RunScan = func(context.Context, scan.Options) (scan.Result, error) {
		return scan.Result{}, errors.New("collector failed")
	}
	rec := request(t, srv.Handler(), "POST", "/api/scans", `{"kind":"local"}`, dash())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start scan = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	status := ""
	for time.Now().Before(deadline) {
		var detail struct {
			Job struct {
				Status string `json:"status"`
			} `json:"job"`
		}
		dashGet(t, srv.Handler(), "/api/scans/"+created.ID, &detail)
		status = detail.Job.Status
		if status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status != "failed" {
		t.Fatalf("scan job status = %q, want failed", status)
	}
	// No asset/report was recorded, so no snapshot may exist.
	var n int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM asset_vulnerability_snapshots`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("failed scan created %d snapshots", n)
	}
}

func TestSnapshotsBackfillOnStartupAndSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "intel.db")
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)

	store, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	// Historical complete and incomplete runs predate the snapshot feature.
	for _, row := range []struct {
		id string
		at time.Time
		ok bool
		f  []model.Finding
	}{
		{"SCAN-HIST-1", t1, true, []model.Finding{trendFinding("web01", "CVE-1", "critical"), trendFinding("web01", "CVE-2", "low")}},
		{"SCAN-HIST-BAD", t1.Add(time.Hour), false, []model.Finding{trendFinding("web01", "CVE-X", "high")}},
		{"SCAN-HIST-2", t2, true, []model.Finding{trendFinding("web01", "CVE-1", "critical")}},
	} {
		flag := row.ok
		rep := model.Report{
			SchemaVersion: "1.0", ReportID: row.id,
			Metadata: model.ScanMetadata{
				ToolVersion: "old", StartedAt: row.at.Add(-time.Minute), FinishedAt: &row.at,
				Mode: "local", Host: "web01", Complete: &flag,
			},
			Findings: row.f,
		}
		payload, err := report.MarshalJSON(rep)
		if err != nil {
			t.Fatal(err)
		}
		rec := model.RunRecord{ID: row.id, Host: "web01", StartedAt: rep.Metadata.StartedAt, FinishedAt: row.at,
			Complete: &flag, FindingCount: len(row.f)}
		if err := store.SaveRun(context.Background(), rec, payload); err != nil {
			t.Fatal(err)
		}
	}
	_ = store.Close()

	srv := trendServerAt(t, &now, cachePath)
	snaps, err := srv.trends.List(context.Background(), "web01", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 2 || snaps[0].ScanID != "SCAN-HIST-1" || snaps[1].ScanID != "SCAN-HIST-2" {
		t.Fatalf("startup backfill snapshots = %+v", snaps)
	}
	if snaps[0].Source != trends.SourceBackfill || snaps[0].Total != 2 || snaps[1].Total != 1 ||
		snaps[1].Remediated == nil || *snaps[1].Remediated != 1 {
		t.Fatalf("backfill content = %+v", snaps)
	}
	// Restart: snapshots persist and remain available through the API.
	_ = srv.Close()
	srv2 := trendServerAt(t, &now, cachePath)
	t.Cleanup(func() { srv2.Close() })
	var out trendResponse
	rec := dashGet(t, srv2.Handler(), "/api/assets/web01/vulnerability-trends?range=all", &out)
	if rec.Code != http.StatusOK || len(out.Points) != 2 || out.Summary == nil || out.Summary.CurrentTotal != 1 {
		t.Fatalf("after restart = %d %+v", rec.Code, out)
	}
}
