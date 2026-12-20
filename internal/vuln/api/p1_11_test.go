package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/inventory"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

func scanFixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"etc", "var/lib/dpkg"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	osRelease := "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n"
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte(osRelease), 0o644); err != nil {
		t.Fatal(err)
	}
	status := "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-0ubuntu3.1\n" +
		"\nPackage: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.21-2ubuntu4\n"
	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// Concurrent report ingestion plus real local scans must not hit SQLite busy
// errors or lose reports, and the materialized model must remain readable.
func TestReadModelConcurrentIngestAndScan(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "intel.db")
	seedCache(t, cachePath)
	srv, err := New(Options{
		CachePath: cachePath, DisableBackgroundJobs: true, ToolVersion: "concurrency-test",
		MaxConcurrentScans: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	root := scanFixtureRoot(t)

	const writers = 20
	var wg sync.WaitGroup
	errCh := make(chan error, writers+3)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			f := testFinding("CVE-2026-55"+string(rune('0'+i%10))+"0", i == 0, "high", "confirmed_applicability", "ubuntu", "Ubuntu", 8.0, "2.0")
			rec, raw := syntheticReport("ingest-host", "SCAN-INGEST-"+string(rune('A'+i)), time.Now().UTC(), f)
			if err := srv.store.SaveRun(context.Background(), rec, raw); err != nil {
				errCh <- err
			}
		}(i)
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := scan.Run(context.Background(), scan.Options{
				Root: root, CachePath: cachePath, Offline: true, SkipRender: true,
				Collectors: []inventory.Collector{&inventory.OSPackageCollector{}},
			}); err != nil {
				errCh <- err
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{Timeout: 30 * time.Second}
			for _, path := range []string{"/api/overview", "/api/assets", "/api/vulnerabilities?limit=10"} {
				resp, err := client.Get(ts.URL + path)
				if err != nil {
					errCh <- err
					return
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- errStatus(path, resp.StatusCode, string(body))
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent ingest/scan failed: %v", err)
		}
	}
	if err := srv.ensureReadModel(context.Background()); err != nil {
		t.Fatalf("projection after concurrent load: %v", err)
	}
	var runs, pending int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM runs`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if runs < writers+3 {
		t.Fatalf("runs = %d, want at least %d (no lost reports)", runs, writers+3)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_pending`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("read model pending = %d err=%v, want 0", pending, err)
	}
}

type statusError string

func (e statusError) Error() string { return string(e) }

func errStatus(path string, code int, detail ...string) error {
	msg := path + " returned status " + http.StatusText(code)
	if len(detail) > 0 {
		msg += ": " + detail[0]
	}
	return statusError(msg)
}

func TestDefaultRetentionPrunesOldRunsAndKeepsRecentOnes(t *testing.T) {
	now := time.Now().UTC()
	srv, err := New(Options{CachePath: filepath.Join(t.TempDir(), "intel.db"), DisableBackgroundJobs: true, ToolVersion: "retention-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.opts.RetentionDays != DefaultRetentionDays || DefaultRetentionDays <= 0 {
		t.Fatalf("default retention = %d, want %d", srv.opts.RetentionDays, DefaultRetentionDays)
	}
	oldRec, oldPayload := syntheticReport("old-host", "SCAN-OLD", now.AddDate(0, 0, -500), testFinding("CVE-2026-1111", false, "high", "confirmed_applicability", "ubuntu", "Ubuntu", 8.0, "2.0"))
	if err := srv.store.SaveRun(context.Background(), oldRec, oldPayload); err != nil {
		t.Fatal(err)
	}
	recentRec, recentPayload := syntheticReport("new-host", "SCAN-NEW", now.Add(-time.Hour), testFinding("CVE-2026-2222", false, "high", "confirmed_applicability", "ubuntu", "Ubuntu", 8.0, "2.0"))
	if err := srv.store.SaveRun(context.Background(), recentRec, recentPayload); err != nil {
		t.Fatal(err)
	}
	_ = srv.store.SetSetting(context.Background(), "feeds.last_refresh", time.Now().UTC().Format(time.RFC3339))
	srv.runMaintenance(context.Background())
	var runs, derivations int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM runs`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if runs != 1 {
		t.Fatalf("runs after retention = %d, want only recent scan", runs)
	}
	var host string
	if err := srv.store.DB().QueryRow(`SELECT host FROM runs`).Scan(&host); err != nil || host != "new-host" {
		t.Fatalf("retained host = %q err=%v", host, err)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM report_derivations`).Scan(&derivations); err != nil {
		t.Fatal(err)
	}
	if derivations != 1 {
		t.Fatalf("derivation rows after prune = %d, want only retained report", derivations)
	}
	// Negative retention keeps everything (operator opt-out).
	keep, err := New(Options{CachePath: filepath.Join(t.TempDir(), "intel.db"), DisableBackgroundJobs: true, ToolVersion: "retention-off", RetentionDays: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer keep.Close()
	if keep.opts.RetentionDays != 0 {
		t.Fatalf("negative retention should disable pruning, got %d", keep.opts.RetentionDays)
	}
}

func TestDefaultScanConcurrencyBound(t *testing.T) {
	srv, err := New(Options{CachePath: filepath.Join(t.TempDir(), "intel.db"), DisableBackgroundJobs: true, ToolVersion: "scan-cap"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if cap(srv.scanSem) != 4 || srv.opts.MaxConcurrentScans != 4 {
		t.Fatalf("default scan concurrency = %d, want 4", cap(srv.scanSem))
	}
}

var _ = model.ApplicabilityConfirmed
