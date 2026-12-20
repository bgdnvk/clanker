package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

// Concurrent rebuilds and downloads must always serve a consistent
// generation: checksum header matches the streamed file and the file exists.
func TestSnapshotConcurrentRebuildAndDownload(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	if _, _, err := srv.intelSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	downloadClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	// Rebuild repeatedly in the background.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 4 && !stop.Load(); i++ {
			srv.snapshot.mu.Lock()
			srv.snapshot.builtAt = time.Now().Add(-48 * time.Hour)
			srv.snapshot.mu.Unlock()
			srv.ensureSnapshotWarm(true)
		}
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				resp, err := downloadClient.Get(ts.URL + "/api/intel/snapshot")
				if err != nil {
					errCh <- err
					return
				}
				body, rerr := io.ReadAll(resp.Body)
				resp.Body.Close()
				if rerr != nil {
					errCh <- rerr
					return
				}
				if resp.StatusCode != http.StatusOK {
					errCh <- errStatus("snapshot", resp.StatusCode, string(body[:min(len(body), 200)]))
					return
				}
				gz, gerr := gzip.NewReader(io.NopCloser(bytes.NewReader(body)))
				if gerr != nil {
					errCh <- gerr
					return
				}
				sum := sha256.New()
				if _, cerr := io.Copy(sum, gz); cerr != nil {
					errCh <- cerr
					return
				}
				gz.Close()
				if got := hex.EncodeToString(sum.Sum(nil)); got != resp.Header.Get("X-Intel-SHA256") {
					errCh <- errStatus("checksum mismatch", 0, got+" vs "+resp.Header.Get("X-Intel-SHA256"))
					return
				}
			}
		}()
	}
	wg.Wait()
	stop.Store(true)
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent snapshot download failed: %v", err)
		}
	}
}

func TestAdoptSnapshotRejectsChecksumMismatch(t *testing.T) {
	srv, cachePath := newTestServer(t)
	if _, _, err := srv.intelSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	dir := filepath.Dir(cachePath)
	// Tamper with the manifest checksum: adoption must fail and rebuild.
	manifest := filepath.Join(dir, snapshotManifestName)
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(string(raw))
	// Corrupt the recorded sha256.
	var m snapshotManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	bad, _ := json.Marshal(m)
	if err := os.WriteFile(manifest, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	seedCache(t, cachePath)
	srv2, err := New(Options{CachePath: cachePath, ToolVersion: "test-1.0", DisableBackgroundJobs: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	srv2.adoptSnapshot()
	if srv2.snapshot.path != "" {
		t.Fatalf("adopted snapshot with mismatched checksum: %s", srv2.snapshot.path)
	}
}

func TestPruneRunsProtectsPendingSnapshotsAndVerifiedProofs(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -500)
	mk := func(id string, complete bool, finished time.Time) {
		t.Helper()
		rec, raw := syntheticReport("prune-host", id, finished)
		if !complete {
			rec.Complete = nil
		}
		if err := srv.store.SaveRun(ctx, rec, raw); err != nil {
			t.Fatal(err)
		}
	}
	// Eligible: derivation done and trend snapshot exists.
	mk("SCAN-PRUNE-OK", true, old)
	if _, err := srv.store.DB().Exec(`UPDATE report_derivations SET status='done' WHERE report_id='SCAN-PRUNE-OK'`); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.trends.Record(ctx, trends.SnapshotInput{
		Asset: "prune-host", ScanID: "SCAN-PRUNE-OK", CompletedAt: old,
		AssessmentComplete: true, ScanStatus: trends.ScanStatusCompleted,
	}); err != nil {
		t.Fatal(err)
	}
	// Pending derivation: must be retained.
	mk("SCAN-PRUNE-PENDING", false, old)
	// Complete but no snapshot yet: must be retained until snapshot exists.
	mk("SCAN-PRUNE-NOSNAP", true, old)
	if _, err := srv.store.DB().Exec(`UPDATE report_derivations SET status='done' WHERE report_id='SCAN-PRUNE-NOSNAP'`); err != nil {
		t.Fatal(err)
	}
	// Verified remediation receipt: retain as durable proof.
	mk("SCAN-PRUNE-VERIFIED", false, old)
	if _, err := srv.store.DB().Exec(`UPDATE report_derivations SET status='done' WHERE report_id='SCAN-PRUNE-VERIFIED'`); err != nil {
		t.Fatal(err)
	}
	postReport(t, srv, "prune-host", "Ubuntu:24.04", "openssl", "CVE-2026-7777", "high", "SCAN-RECENT-ITEM")
	if _, err := srv.store.DB().Exec(`UPDATE remediation_items SET report_id='SCAN-PRUNE-OK', verified_report_id='SCAN-PRUNE-VERIFIED' WHERE asset='prune-host'`); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`INSERT INTO agent_tasks (id, agent_id, kind, status, requested_at, report_id)
		VALUES ('TASK-PRUNE', 'AGT-x', 'scan', 'done', ?, 'SCAN-PRUNE-OK')`, old.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	removed, err := srv.store.PruneRuns(ctx, now.AddDate(0, 0, -400).Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		rows, _ := srv.store.DB().Query(`SELECT id FROM runs`)
		var ids []string
		for rows.Next() {
			var id string
			_ = rows.Scan(&id)
			ids = append(ids, id)
		}
		rows.Close()
		t.Fatalf("pruned %d runs, want 1 eligible run; remaining=%v", removed, ids)
	}
	for _, id := range []string{"SCAN-PRUNE-OK", "SCAN-PRUNE-PENDING", "SCAN-PRUNE-NOSNAP", "SCAN-PRUNE-VERIFIED"} {
		var n int
		if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM runs WHERE id = ?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		want := 1
		if id == "SCAN-PRUNE-OK" {
			want = 0
		}
		if n != want {
			t.Fatalf("run %s count = %d, want %d", id, n, want)
		}
	}
	var taskRef string
	if err := srv.store.DB().QueryRow(`SELECT report_id FROM agent_tasks WHERE id='TASK-PRUNE'`).Scan(&taskRef); err != nil {
		t.Fatal(err)
	}
	if taskRef != "" {
		t.Fatalf("deleted run left dangling agent task reference: %q", taskRef)
	}
	var itemReport, itemVerified string
	if err := srv.store.DB().QueryRow(`SELECT report_id, verified_report_id FROM remediation_items WHERE asset='prune-host'`).Scan(&itemReport, &itemVerified); err != nil {
		t.Fatal(err)
	}
	if itemReport != "" || itemVerified != "SCAN-PRUNE-VERIFIED" {
		t.Fatalf("remediation references after prune: report=%q verified=%q", itemReport, itemVerified)
	}
}
