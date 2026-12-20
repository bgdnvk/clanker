package api

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

// TestCancelledScanStaysCancelled is the regression test for the defect found by
// the Playwright suite: cancelling a scan left the job goroutine running, which
// then tried to mark the job completed and record a report.
func TestCancelledScanStaysCancelled(t *testing.T) {
	srv, _ := newTestServer(t)

	started := make(chan struct{})
	srv.opts.RunScan = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		close(started)
		<-ctx.Done() // behave like a real scan: work until cancelled
		return scan.Result{}, ctx.Err()
	}

	var job intel.Job
	if rec := doJSON(t, srv.Handler(), "POST", "/api/scans", map[string]any{"kind": "local"}, &job); rec.Code != http.StatusAccepted {
		t.Fatalf("start status %d", rec.Code)
	}
	<-started

	if rec := doJSON(t, srv.Handler(), "POST", "/api/scans/"+job.ID+"/cancel", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("cancel status %d", rec.Code)
	}

	// Give the goroutine time to finish and attempt to overwrite the job.
	for i := 0; i < 20; i++ {
		stored, err := srv.store.GetJob(context.Background(), job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored != nil && stored.Status == intel.JobDone {
			t.Fatalf("cancelled job was overwritten as completed: %+v", stored)
		}
		if stored != nil && stored.ReportID != "" {
			t.Fatalf("cancelled job recorded a report: %s", stored.ReportID)
		}
		time.Sleep(25 * time.Millisecond)
	}
	stored, err := srv.store.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Status != intel.JobCanceled {
		t.Fatalf("expected a cancelled job, got %+v", stored)
	}
	runs, err := srv.store.ListRuns(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if run.ID == stored.ReportID {
			t.Fatal("cancelled scan was stored as an assessment")
		}
	}
}

// TestStartupMarksOrphanedJobsFailed is the regression test for scan jobs left
// 'running' when the server dies mid-job: the next process must mark them
// failed so the scans list never shows a job running forever.
func TestStartupMarksOrphanedJobsFailed(t *testing.T) {
	srv, cachePath := newTestServer(t)
	ctx := context.Background()

	running := intel.Job{ID: "SCAN-orphan", Kind: "local", Status: intel.JobRunning, StartedAt: time.Now()}
	if err := srv.store.CreateJob(ctx, running); err != nil {
		t.Fatal(err)
	}
	finished := intel.Job{ID: "SCAN-fine", Kind: "local", Status: intel.JobDone, StartedAt: time.Now()}
	if err := srv.store.CreateJob(ctx, finished); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	// A new process opens the same cache and must reconcile the orphan.
	srv2, err := New(Options{DisableBackgroundJobs: true, CachePath: cachePath})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()

	got, err := srv2.store.GetJob(ctx, "SCAN-orphan")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Status != intel.JobFailed {
		t.Fatalf("orphaned job was not marked failed: %+v", got)
	}
	if got.FinishedAt == nil {
		t.Fatal("orphaned job has no finished_at")
	}
	kept, _ := srv2.store.GetJob(ctx, "SCAN-fine")
	if kept == nil || kept.Status != intel.JobDone {
		t.Fatalf("terminal job was changed: %+v", kept)
	}
}

// TestFinishJobCannotReviveTerminalStates covers the store-level guard.
func TestFinishJobCannotReviveTerminalStates(t *testing.T) {
	_, cachePath := newTestServer(t)
	store, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	job := intel.Job{ID: "SCAN-guard", Kind: "local", Status: intel.JobRunning, StartedAt: time.Now()}
	if err := store.CreateJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishJob(ctx, job.ID, intel.JobCanceled, "", "canceled by user"); err != nil {
		t.Fatal(err)
	}
	// The worker goroutine now reports completion: it must be ignored.
	_ = store.FinishJob(ctx, job.ID, intel.JobDone, "SCAN-late", "")
	got, err := store.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != intel.JobCanceled || got.ReportID != "" {
		t.Fatalf("terminal state was overwritten: %+v", got)
	}
	// Progress ticks after the end must be ignored too.
	_ = store.UpdateJobProgress(ctx, job.ID, "matching", "late", 75)
	got, _ = store.GetJob(ctx, job.ID)
	if got.Percent != 0 || got.Stage != "" || got.StageDetail != "" {
		t.Fatalf("progress written after the job finished: %+v", got)
	}
}

func TestCancelWinsRaceAgainstSuccessfulWorkerAndSkipsReconcile(t *testing.T) {
	srv, _ := newTestServer(t)
	started := make(chan struct{})
	release := make(chan struct{})
	srv.opts.RunScan = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		close(started)
		<-release
		// Simulate a scan that completed just as cancellation arrived and
		// ignored its context: the worker must not reconcile or record it.
		complete := true
		now := time.Now().UTC()
		return scan.Result{
			Report: model.Report{
				SchemaVersion: "1.0", ReportID: "SCAN-RACE-REPORT",
				Metadata: model.ScanMetadata{Host: "race-host", Mode: "local", Complete: &complete, StartedAt: now, FinishedAt: &now},
				Findings: []model.Finding{{
					FindingID: "F-RACE", Asset: "race-host", Ecosystem: "Ubuntu", Product: "openssl",
					InstalledVersion: "3.0.1", VulnerabilityID: "CVE-2026-9901", Severity: "high",
					Affected: model.ApplicabilityConfirmed,
				}},
			},
			Incomplete: false,
		}, nil
	}
	var job intel.Job
	if rec := doJSON(t, srv.Handler(), "POST", "/api/scans", map[string]any{"kind": "local"}, &job); rec.Code != http.StatusAccepted {
		t.Fatalf("start status %d", rec.Code)
	}
	<-started
	if rec := doJSON(t, srv.Handler(), "POST", "/api/scans/"+job.ID+"/cancel", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("cancel status %d: %s", rec.Code, rec.Body.String())
	}
	close(release)
	time.Sleep(100 * time.Millisecond)
	stored, err := srv.store.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Status != intel.JobCanceled || stored.ReportID != "" {
		t.Fatalf("race worker revived job: %+v", stored)
	}
	items, err := srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("canceled race worker reconciled remediation items: %+v", items)
	}
}

func TestBoundedConcurrentScans(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.opts.MaxConcurrentScans = 2
	srv.scanSem = make(chan struct{}, 2)
	var active, maxActive atomic.Int32
	srv.opts.RunScan = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			m := maxActive.Load()
			if n <= m || maxActive.CompareAndSwap(m, n) {
				break
			}
		}
		select {
		case <-ctx.Done():
			return scan.Result{}, ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
		complete := true
		now := time.Now().UTC()
		return scan.Result{Report: model.Report{
			SchemaVersion: "1.0", ReportID: "SCAN-CONC-" + time.Now().Format("150405.000000"),
			Metadata: model.ScanMetadata{Host: "conc-host", Mode: "local", Complete: &complete, StartedAt: now, FinishedAt: &now},
		}}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := doJSON(t, srv.Handler(), "POST", "/api/scans", map[string]any{"kind": "local"}, nil)
			if rec.Code != http.StatusAccepted {
				t.Errorf("start status %d", rec.Code)
			}
		}()
	}
	wg.Wait()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.jobs.active() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if maxActive.Load() > 2 {
		t.Fatalf("max concurrent scans = %d, want <= 2", maxActive.Load())
	}
	if maxActive.Load() < 2 {
		t.Fatalf("scans did not overlap; max concurrent = %d", maxActive.Load())
	}
}

func TestFeedUpdateCancellationStopsBlockedSource(t *testing.T) {
	srv, _ := newTestServer(t)
	started := make(chan struct{})
	orig := kevFetchFunc
	t.Cleanup(func() { kevFetchFunc = orig })
	kevFetchFunc = func(ctx context.Context) ([]intel.KEVEntry, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var job intel.Job
	if rec := doJSON(t, srv.Handler(), "POST", "/api/feeds/update", nil, &job); rec.Code != http.StatusAccepted {
		t.Fatalf("feed update status %d: %s", rec.Code, rec.Body.String())
	}
	<-started
	cancelDone := make(chan int, 1)
	go func() {
		rec := doJSON(t, srv.Handler(), "POST", "/api/scans/"+job.ID+"/cancel", nil, nil)
		cancelDone <- rec.Code
	}()
	select {
	case code := <-cancelDone:
		if code != http.StatusOK {
			t.Fatalf("cancel status %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("feed cancel did not return promptly")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stored, _ := srv.store.GetJob(context.Background(), job.ID)
		if stored != nil && stored.Status == intel.JobCanceled {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	stored, _ := srv.store.GetJob(context.Background(), job.ID)
	t.Fatalf("feed job did not become canceled: %+v", stored)
}
