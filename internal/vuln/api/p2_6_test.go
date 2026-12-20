package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadyChecksDatabaseAndSchemaWhileHealthStaysLive(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := request(t, srv.Handler(), "GET", "/api/ready", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ready = %d: %s", rec.Code, rec.Body.String())
	}
	var report readyReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Ready || report.Status != "ok" || report.SchemaVersion != schemaCurrentVersion {
		t.Fatalf("ready report = %+v", report)
	}
	if report.Checks["database"] != "ok" || report.Checks["schema"] != "ok" {
		t.Fatalf("checks = %+v", report.Checks)
	}

	// Break the database: liveness must stay 200, readiness must fail 503.
	if err := srv.store.DB().Close(); err != nil {
		t.Fatal(err)
	}
	health := request(t, srv.Handler(), "GET", "/api/health", "", nil)
	if health.Code != http.StatusOK {
		t.Fatalf("liveness changed with closed DB: %d %s", health.Code, health.Body.String())
	}
	rec = request(t, srv.Handler(), "GET", "/api/ready", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready with closed DB = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Ready || report.Status != "degraded" || report.Checks["database"] == "ok" {
		t.Fatalf("ready report on closed DB = %+v", report)
	}
}

func TestBackgroundLoopRecoversFromPanicAndReportsStatus(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runs int32
	done := make(chan struct{})
	srv.startSupervisedLoop(ctx, "panic_test", 10*time.Millisecond, true, func(context.Context) error {
		if atomic.AddInt32(&runs, 1) == 1 {
			panic("injected loop failure")
		}
		select {
		case <-done:
		default:
			close(done)
		}
		return nil
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not recover after panic")
	}
	status := srv.backgroundStatusNow()["panic_test"]
	raw, _ := json.Marshal(status)
	var st struct {
		Runs     int64  `json:"runs"`
		Panics   int64  `json:"panics"`
		Failures int64  `json:"consecutive_failures"`
		LastErr  string `json:"last_error"`
		Success  string `json:"last_success_at"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Panics < 1 || st.Runs < 2 || st.LastErr == "" || st.Success == "" {
		t.Fatalf("loop status = %s", raw)
	}
	// /api/meta carries the authenticated background status.
	var meta map[string]any
	dashGet(t, srv.Handler(), "/api/meta", &meta)
	bg, ok := meta["background"].(map[string]any)
	if !ok || bg["panic_test"] == nil {
		t.Fatalf("meta background = %+v", meta["background"])
	}
}

func TestMaintenanceSweepIsSingleFlight(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.maintenanceRun.Lock()
	done := make(chan error, 1)
	go func() { done <- srv.runMaintenance(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("skipped maintenance returned error: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		srv.maintenanceRun.Unlock()
		t.Fatal("concurrent maintenance sweep blocked instead of skipping")
	}
	srv.maintenanceRun.Unlock()
}
