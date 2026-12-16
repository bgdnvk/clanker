package intel

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// FailOrphanedJobs must flip only jobs still marked running; a new server process
// means every such job was orphaned by a crash or restart.
func TestFailOrphanedJobs(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	jobs := []Job{
		{ID: "SCAN-a", Kind: "feeds", Status: JobRunning, StartedAt: time.Now()},
		{ID: "SCAN-b", Kind: "local", Status: JobRunning, StartedAt: time.Now()},
		{ID: "SCAN-c", Kind: "local", Status: JobDone, StartedAt: time.Now()},
	}
	for _, j := range jobs {
		if err := st.CreateJob(ctx, j); err != nil {
			t.Fatalf("CreateJob: %v", err)
		}
	}

	n, err := st.FailOrphanedJobs(ctx)
	if err != nil {
		t.Fatalf("FailOrphanedJobs: %v", err)
	}
	if n != 2 {
		t.Fatalf("changed %d rows, want 2", n)
	}
	for _, id := range []string{"SCAN-a", "SCAN-b"} {
		got, err := st.GetJob(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.Status != JobFailed {
			t.Fatalf("%s: status %q, want failed", id, func() string {
				if got == nil {
					return "<nil>"
				}
				return got.Status
			}())
		}
		if got.FinishedAt == nil {
			t.Fatalf("%s: no finished_at", id)
		}
		if got.Error == "" {
			t.Fatalf("%s: no error message", id)
		}
	}
	// Terminal rows must be untouched.
	got, _ := st.GetJob(ctx, "SCAN-c")
	if got == nil || got.Status != JobDone || got.FinishedAt != nil {
		t.Fatalf("completed job was changed: %+v", got)
	}
	// Idempotent: nothing left to mark.
	if n, _ := st.FailOrphanedJobs(ctx); n != 0 {
		t.Fatalf("second sweep changed %d rows, want 0", n)
	}
}

// The cache is a map of every host in the estate, its packages and its problems. It must
// not be readable by another account on the same machine.
func TestStoreFilesArePrivateToTheServiceAccount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "intel.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()
	// Force the WAL to exist so its permissions are checked too.
	if err := st.AppendAudit(context.Background(), AuditEntry{At: "2026-01-01T00:00:00Z", Action: "test"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(f)
		if err != nil {
			continue // -shm is created lazily
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s is %#o, want 0600", filepath.Base(f), perm)
		}
	}
}

// A pre-existing world-readable database is repaired on open, because deployments that
// started before this check existed would otherwise stay exposed.
func TestOpenStoreRepairsLoosePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "intel.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	st.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := OpenStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %#o after reopen, want 0600", perm)
	}
}

// A cache created by an older agent lacks the advisory primary keys, so an
// upsert fails with "ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE
// constraint". Opening it must migrate the keys without dropping data.
func TestOpenStoreMigratesLegacyAdvisoryKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intel.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE advisories(source TEXT, advisory_id TEXT, modified TEXT, published TEXT, payload TEXT, fetched_at TEXT);
		CREATE TABLE advisory_packages(ecosystem TEXT, package TEXT, source TEXT, advisory_id TEXT);
		CREATE TABLE kev(cve TEXT, date_added TEXT, vendor TEXT, product TEXT, name TEXT, ransomware TEXT, url TEXT, fetched_at TEXT);
		CREATE TABLE epss(cve TEXT, score REAL, percentile REAL, model TEXT, score_date TEXT);
		CREATE TABLE sync_state(source TEXT, last_sync TEXT, records INTEGER, detail TEXT);
		INSERT INTO advisories VALUES ('Ubuntu','UBUNTU-CVE-1','', '', '{"old":1}', '2026-01-01T00:00:00Z');
		INSERT INTO advisories VALUES ('Ubuntu','UBUNTU-CVE-1','', '', '{"new":2}', '2026-01-02T00:00:00Z');
		INSERT INTO advisory_packages VALUES ('Ubuntu:24.04','openssl','Ubuntu','UBUNTU-CVE-1');
		INSERT INTO advisory_packages VALUES ('Ubuntu:24.04','openssl','Ubuntu','UBUNTU-CVE-1');
		INSERT INTO kev VALUES ('CVE-1','2026-01-01','','','','','','2026-01-01T00:00:00Z');
		INSERT INTO kev VALUES ('CVE-1','2026-01-02','','','','','','2026-01-02T00:00:00Z');
		INSERT INTO epss VALUES ('CVE-1',0.5,0.9,'','');
		INSERT INTO epss VALUES ('CVE-1',0.6,0.9,'','');
		INSERT INTO sync_state VALUES ('KEV','2026-01-01T00:00:00Z',1,'');
		INSERT INTO sync_state VALUES ('KEV','2026-01-02T00:00:00Z',1,'');
	`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	st, err := OpenStore(path)
	if err != nil {
		t.Fatalf("OpenStore legacy cache: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	var count int
	if err := st.DB().QueryRowContext(ctx, `SELECT count(*) FROM advisories`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("legacy advisories not deduplicated: %d", count)
	}
	adv := Advisory{ID: "UBUNTU-CVE-1", Source: "Ubuntu", FetchedAt: time.Now().UTC(),
		Affected: []Affected{{Ecosystem: "Ubuntu:24.04", Name: "openssl"}}}
	if err := st.SaveAdvisories(ctx, []Advisory{adv}); err != nil {
		t.Fatalf("SaveAdvisories after migration: %v", err)
	}
	if err := st.DB().QueryRowContext(ctx, `SELECT count(*) FROM advisory_packages`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("advisory package index duplicated: %d", count)
	}
	if err := st.SaveKEV(ctx, []KEVEntry{{CVEID: "CVE-1", DateAdded: "2026-01-02"}}); err != nil {
		t.Fatalf("SaveKEV after migration: %v", err)
	}
	if err := st.SaveEPSS(ctx, []EPSSEntry{{CVE: "CVE-1", Score: 0.7, Percentile: 0.9}}, 10); err != nil {
		t.Fatalf("SaveEPSS after migration: %v", err)
	}
	if err := st.RecordSync(ctx, "KEV", 1, "migrated"); err != nil {
		t.Fatalf("RecordSync after migration: %v", err)
	}
}
