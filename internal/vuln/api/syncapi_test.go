package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/msrc"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
)

// fakeSyncFuncs replaces every network-bound sync function for tests.
type fakeSyncFuncs struct {
	kevCalls, epssCalls, nvdCalls, msrcCalls atomic.Int32
	now                                      time.Time
}

func (f *fakeSyncFuncs) at() time.Time {
	if !f.now.IsZero() {
		return f.now
	}
	return time.Now().UTC()
}

func (f *fakeSyncFuncs) install(t *testing.T) {
	t.Helper()
	oldKev, oldEpss, oldNVD, oldMSRC := kevFetchFunc, epssFetchFunc, nvdSyncFunc, msrcSyncFunc
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		f.kevCalls.Add(1)
		return []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}, nil
	}
	epssFetchFunc = func(ctx context.Context) ([]intel.EPSSEntry, error) {
		f.epssCalls.Add(1)
		return []intel.EPSSEntry{{CVE: "CVE-2026-0001", Score: 0.5, Percentile: 0.9}}, nil
	}
	nvdSyncFunc = func(ctx context.Context, path string, opts nvd.SyncOptions, w io.Writer) error {
		f.nvdCalls.Add(1)
		if opts.Reporter != nil {
			opts.Reporter("downloading", nvd.ProgressReport{Bytes: 2048, Records: 1, ExpectedRecords: 1})
		}
		// The real sync records its success in the store; the fake must do
		// the same or the status view cannot see the dataset.
		store, err := intel.OpenStore(path)
		if err != nil {
			return err
		}
		defer store.Close()
		if err := nvd.EnsureSchema(store.DB()); err != nil {
			return err
		}
		now := f.at()
		if _, _, err := nvd.NewStore(store.DB()).SaveCVEs(ctx, []nvd.Record{{
			ID: "CVE-2026-0001", Status: "Analyzed", Description: "fixture",
		}}, now); err != nil {
			return err
		}
		seq, err := nvd.NewStore(store.DB()).RecordSyncStart(ctx, "cves", "full", time.Time{}, time.Time{}, now)
		if err != nil {
			return err
		}
		return nvd.NewStore(store.DB()).RecordSyncFinish(ctx, seq, "ok", 1, 1, 0, 0, "", now)
	}
	msrcSyncFunc = func(ctx context.Context, db *sql.DB, opts msrc.SyncOptions) (msrc.SyncState, error) {
		f.msrcCalls.Add(1)
		// Record the state the real sync would record so cadence checks see it.
		st := msrc.SyncState{SyncedAt: f.at(), Documents: 1, Available: 1, CVE: 1, Fixes: 1, Months: 1}
		if err := msrc.EnsureSchema(db); err != nil {
			return msrc.SyncState{}, err
		}
		raw, _ := json.Marshal(st)
		if _, err := db.Exec(`INSERT INTO msrc_sync (id, synced_at, state) VALUES (1,?,?)
			ON CONFLICT(id) DO UPDATE SET synced_at=excluded.synced_at, state=excluded.state`,
			st.SyncedAt.Format(time.RFC3339), string(raw)); err != nil {
			return msrc.SyncState{}, err
		}
		return st, nil
	}
	t.Cleanup(func() {
		kevFetchFunc, epssFetchFunc, nvdSyncFunc, msrcSyncFunc = oldKev, oldEpss, oldNVD, oldMSRC
	})
}

func TestScheduledIntelligenceSyncRunsWhenDue(t *testing.T) {
	fakes := &fakeSyncFuncs{}
	srv, _ := newTestServer(t)
	fakes.now = srv.opts.Now()
	fakes.install(t)

	// Backdate KEV and EPSS so both are due.
	old := srv.opts.Now().Add(-48 * time.Hour)
	for _, src := range []string{"KEV", "EPSS"} {
		if err := srv.store.RecordSyncAt(context.Background(), src, 1, "backdated", old); err != nil {
			t.Fatal(err)
		}
	}

	srv.runIntelligenceSync(context.Background())
	srv.syncWG.Wait()

	if fakes.kevCalls.Load() != 1 || fakes.epssCalls.Load() != 1 {
		t.Fatalf("due sources must run once: kev=%d epss=%d", fakes.kevCalls.Load(), fakes.epssCalls.Load())
	}
	if fakes.nvdCalls.Load() != 1 {
		t.Fatalf("first NVD population must run when never synced, calls=%d", fakes.nvdCalls.Load())
	}

	// The status view must reflect the outcomes, not just the calls.
	view := srv.buildIntelSyncView(context.Background())
	byID := map[string]intelSourceStatus{}
	for _, st := range view.Sources {
		byID[st.Source] = st
	}
	if byID["kev"].DatasetRecords != 1 || byID["kev"].LastSuccess == nil {
		t.Fatalf("kev status: %+v", byID["kev"])
	}
	if byID["epss"].DatasetRecords != 1 || byID["epss"].LastSuccess == nil {
		t.Fatalf("epss status: %+v", byID["epss"])
	}
	if !byID["nvd"].DatasetAvailable {
		t.Fatalf("nvd dataset must be marked available after a sync: %+v", byID["nvd"])
	}
	// Scheduled history must record the real trigger and non-zero totals for
	// every source that imported records, not placeholder zeros.
	for _, source := range []string{"kev", "epss", "nvd", "msrc"} {
		rows, err := intel.SyncRunHistory(context.Background(), srv.store.DB(), intel.SyncRunFilter{Source: source, Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			t.Fatalf("%s sync history missing", source)
		}
		row := rows[0]
		if row.Status != "ok" || row.Trigger != "scheduled" {
			t.Fatalf("%s history status/trigger wrong: %+v", source, row)
		}
		if row.Imported == 0 && row.TotalSeen == 0 {
			t.Fatalf("%s history totals are zero: %+v", source, row)
		}
	}
}

func TestScheduledIntelligenceSyncSkipsSourcesNotDue(t *testing.T) {
	fakes := &fakeSyncFuncs{}
	srv, _ := newTestServer(t)
	recent := srv.opts.Now().Add(-time.Hour)
	fakes.now = recent
	fakes.install(t)

	for _, src := range []string{"KEV", "EPSS"} {
		if err := srv.store.RecordSyncAt(context.Background(), src, 1, "recent", recent); err != nil {
			t.Fatal(err)
		}
	}
	// Record a recent NVD and MSRC success using the same fake functions, then
	// reset counters: this proves the scheduler itself is idle, not that the
	// fakes were never called during setup.
	if err := nvdSyncFunc(context.Background(), srv.opts.CachePath, nvd.SyncOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := msrcSyncFunc(context.Background(), srv.store.DB(), msrc.SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	fakes.kevCalls.Store(0)
	fakes.epssCalls.Store(0)
	fakes.nvdCalls.Store(0)
	fakes.msrcCalls.Store(0)

	srv.runIntelligenceSync(context.Background())
	srv.syncWG.Wait()
	if fakes.kevCalls.Load() != 0 || fakes.epssCalls.Load() != 0 || fakes.nvdCalls.Load() != 0 || fakes.msrcCalls.Load() != 0 {
		t.Fatalf("not-due sources must not run: kev=%d epss=%d nvd=%d msrc=%d",
			fakes.kevCalls.Load(), fakes.epssCalls.Load(), fakes.nvdCalls.Load(), fakes.msrcCalls.Load())
	}
}

func TestScheduledIntelligenceSyncDisabledStaysInactive(t *testing.T) {
	fakes := &fakeSyncFuncs{}
	fakes.install(t)
	srv, _ := newTestServer(t) // background jobs are disabled in tests
	srv.startIntelligenceSync()
	srv.syncWG.Wait()
	if fakes.kevCalls.Load() != 0 || fakes.epssCalls.Load() != 0 || fakes.nvdCalls.Load() != 0 || fakes.msrcCalls.Load() != 0 {
		t.Fatalf("disabled scheduler must not start syncs: kev=%d epss=%d nvd=%d msrc=%d",
			fakes.kevCalls.Load(), fakes.epssCalls.Load(), fakes.nvdCalls.Load(), fakes.msrcCalls.Load())
	}
}

func TestScheduledIntelligenceSyncCancellationStopsCleanly(t *testing.T) {
	srv, _ := newTestServer(t)
	started := make(chan struct{})
	old := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = old })
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv.runScheduledSync(ctx, "kev")
	<-started
	cancel()
	srv.syncWG.Wait()
	if _, busy := srv.registry.get("kev"); busy {
		t.Fatal("cancelled sync must release its registry slot")
	}
	var hist struct {
		Items []intel.SyncRunRow `json:"items"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/intel/sync/history?source=kev", nil, &hist); rec.Code != http.StatusOK {
		t.Fatalf("history: %d", rec.Code)
	}
	if len(hist.Items) == 0 || hist.Items[0].Status != "cancelled" {
		t.Fatalf("cancelled sync must be recorded as cancelled: %+v", hist.Items)
	}
}

func TestScheduledIntelligenceSyncFailurePreservesState(t *testing.T) {
	srv, _ := newTestServer(t)
	old := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = old })
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		return nil, context.DeadlineExceeded
	}
	before, err := srv.store.KEVCount(context.Background())
	if err != nil || before == 0 {
		t.Fatalf("fixture KEV state missing: %d %v", before, err)
	}
	srv.runScheduledSync(context.Background(), "kev")
	srv.syncWG.Wait()
	after, err := srv.store.KEVCount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("failed sync must preserve existing KEV records: before=%d after=%d", before, after)
	}
	var hist struct {
		Items []intel.SyncRunRow `json:"items"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/intel/sync/history?source=kev", nil, &hist); rec.Code != http.StatusOK {
		t.Fatalf("history: %d", rec.Code)
	}
	if len(hist.Items) == 0 || hist.Items[0].Status != "failed" {
		t.Fatalf("failed sync must be recorded as failed: %+v", hist.Items)
	}
}

func TestScheduledIntelligenceSyncDoesNotDuplicateRunningWork(t *testing.T) {
	srv, _ := newTestServer(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	old := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = old })
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}, nil
	}
	_, started1, err1 := srv.syncOneSource(context.Background(), "kev", "manual", "tester")
	if err1 != nil || !started1 {
		t.Fatalf("first start: %v", err1)
	}
	<-started
	if _, started2, err2 := srv.syncOneSource(context.Background(), "kev", "manual", "tester"); err2 == nil || started2 {
		t.Fatalf("duplicate sync must be refused: started=%v err=%v", started2, err2)
	}
	close(release)
	srv.syncWG.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate scheduling executed work twice: calls=%d", calls.Load())
	}
}

func TestSyncRegistryPreventsDuplicates(t *testing.T) {
	srv, _ := newTestServer(t)
	old := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = old })
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		return []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}, nil
	}
	if _, started, err := srv.syncOneSource(context.Background(), "kev", "manual", "tester"); err != nil || !started {
		t.Fatalf("first start: %v", err)
	}
	srv.syncWG.Wait()
	if _, busy := srv.registry.get("kev"); busy {
		t.Fatal("completed sync must leave the registry")
	}
	if _, started, err := srv.syncOneSource(context.Background(), "kev", "manual", "tester"); err != nil || !started {
		t.Fatalf("retry after completion: %v", err)
	}
	srv.syncWG.Wait()
}

func TestIntelSyncEndpoints(t *testing.T) {
	fakes := &fakeSyncFuncs{}
	fakes.install(t)
	srv, _ := newTestServer(t)
	// Hold the first KEV fetch so the duplicate-start check is deterministic.
	previousKev := kevFetchFunc
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		once.Do(func() { close(started); <-release })
		return previousKev(ctx)
	}
	t.Cleanup(func() { kevFetchFunc = previousKev })

	// Status view.
	var view intelSyncView
	if rec := doJSON(t, srv.Handler(), "GET", "/api/intel/sync", nil, &view); rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}
	if len(view.Sources) != 5 {
		t.Fatalf("sources = %d, want 5", len(view.Sources))
	}

	// Start one source.
	var start struct {
		JobID    string `json:"job_id"`
		Accepted bool   `json:"accepted"`
	}
	if rec := doJSON(t, srv.Handler(), "POST", "/api/intel/sync/kev", nil, &start); rec.Code != http.StatusAccepted || !start.Accepted {
		t.Fatalf("start: %d %+v", rec.Code, start)
	}
	<-started
	// Duplicate while running → 409.
	rec := doJSON(t, srv.Handler(), "POST", "/api/intel/sync/kev", nil, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate must be 409, got %d", rec.Code)
	}
	// Unknown source → 400.
	if rec := doJSON(t, srv.Handler(), "POST", "/api/intel/sync/bogus", nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown source must be 400, got %d", rec.Code)
	}
	// Cancel a running job.
	if rec := doJSON(t, srv.Handler(), "POST", "/api/intel/sync/epss/cancel", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("cancel with nothing running must be 404, got %d", rec.Code)
	}
	close(release)
	srv.syncWG.Wait()

	var hist struct {
		Items []intel.SyncRunRow `json:"items"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/intel/sync/history?source=kev", nil, &hist); rec.Code != http.StatusOK {
		t.Fatalf("history: %d", rec.Code)
	}
	if len(hist.Items) == 0 {
		t.Fatal("the run must appear in history")
	}
	foundOK := false
	for _, row := range hist.Items {
		if row.Status == "ok" {
			foundOK = true
		}
		if row.Trigger != "manual" {
			t.Fatalf("manual trigger not recorded: %+v", row)
		}
	}
	if !foundOK {
		t.Fatalf("history has no successful row: %+v", hist.Items)
	}
	for _, row := range hist.Items {
		if row.Status == "ok" {
			if row.Mode != "full" {
				t.Fatalf("successful KEV sync mode = %q, want full", row.Mode)
			}
			if row.TotalSeen != 1 || row.Imported != 1 {
				t.Fatalf("successful KEV sync totals = %+v, want total=1 imported=1", row)
			}
		}
	}
}

// A manual sync accepted over real HTTP must keep running after the handler
// returns. Go's HTTP server cancels r.Context() when ServeHTTP returns; the old
// code derived the worker context from it and cancelled every manual sync.
func TestManualIntelSyncSurvivesHTTPRequestCompletion(t *testing.T) {
	srv, _ := newTestServer(t)
	old := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = old })
	started := make(chan struct{})
	release := make(chan struct{})
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		close(started)
		select {
		case <-release:
			return []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	resp, err := ts.Client().Post(ts.URL+"/api/intel/sync/kev", "application/json", nil)
	if err != nil {
		t.Fatalf("POST sync: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start sync status = %d, want 202", resp.StatusCode)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("sync worker did not start")
	}
	// Give net/http a moment to finish ServeHTTP and cancel its request context;
	// releasing the fake fetch now proves the worker was not cancelled with it.
	time.Sleep(100 * time.Millisecond)
	close(release)
	srv.syncWG.Wait()

	var hist struct {
		Items []intel.SyncRunRow `json:"items"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/intel/sync/history?source=kev", nil, &hist); rec.Code != http.StatusOK {
		t.Fatalf("history: %d", rec.Code)
	}
	if len(hist.Items) == 0 {
		t.Fatal("manual sync did not record history")
	}
	row := hist.Items[0]
	if row.Status != "ok" {
		t.Fatalf("manual sync status = %q, want ok: %+v", row.Status, row)
	}
	if row.Trigger != "manual" || row.Mode != "full" {
		t.Fatalf("manual sync metadata wrong: trigger=%q mode=%q", row.Trigger, row.Mode)
	}
	if row.TotalSeen != 1 || row.Imported != 1 || row.Failed != 0 {
		t.Fatalf("manual sync totals wrong: %+v", row)
	}
	if strings.Contains(row.Detail, "cancel") {
		t.Fatalf("manual sync was cancelled: %+v", row)
	}
}

// Closing the server cancels detached sync workers instead of leaking them.
func TestServerCloseCancelsDetachedSync(t *testing.T) {
	srv, _ := newTestServer(t)
	old := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = old })
	started := make(chan struct{})
	stopped := make(chan struct{})
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	}
	if _, ok, err := srv.syncOneSource(context.Background(), "kev", "manual", "tester"); err != nil || !ok {
		t.Fatalf("start sync: started=%v err=%v", ok, err)
	}
	<-started
	_ = srv.Close()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("server shutdown did not cancel the sync context")
	}
	srv.syncWG.Wait()
}

// TestIntelSyncStatusDerivation pins the user-facing lifecycle: a source
// that synced successfully must report "up_to_date" (never "not_initialized"),
// and OSV must report "on_demand" because it is fetched per assessment.
func TestIntelSyncStatusDerivation(t *testing.T) {
	fakes := &fakeSyncFuncs{}
	fakes.install(t)
	srv, _ := newTestServer(t)

	// Run one KEV sync to completion so real history and dataset exist.
	if _, started, err := srv.syncOneSource(context.Background(), "kev", "manual", "tester"); err != nil || !started {
		t.Fatalf("kev sync start: %v", err)
	}
	srv.syncWG.Wait()

	var view intelSyncView
	if rec := doJSON(t, srv.Handler(), "GET", "/api/intel/sync", nil, &view); rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}
	byID := map[string]intelSourceStatus{}
	for _, st := range view.Sources {
		byID[st.Source] = st
	}
	if byID["kev"].Status != "up_to_date" {
		t.Fatalf("synced kev status = %q, want up_to_date (freshness %q)", byID["kev"].Status, byID["kev"].Freshness)
	}
	if byID["osv"].Status != "on_demand" {
		t.Fatalf("osv status = %q, want on_demand", byID["osv"].Status)
	}
	if byID["osv"].Freshness != "n_a" {
		t.Fatalf("osv freshness = %q, want n_a", byID["osv"].Freshness)
	}
	if view.NeverSynced < 0 || view.UpToDate < 1 {
		t.Fatalf("counters wrong: up_to_date=%d never=%d", view.UpToDate, view.NeverSynced)
	}
}

// waitFor is used by unrelated snapshot tests that wait on a background rebuild
// without a completion handle.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met within 10s")
}
