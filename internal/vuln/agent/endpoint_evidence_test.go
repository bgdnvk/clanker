package agent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// writeCache creates a dataset holding one intelligence row and, when runID is
// set, one endpoint-local run, the way a previous install left it.
func writeCache(t *testing.T, path, cve, runID string) {
	t.Helper()
	db, err := openSQLiteRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE kev (cve TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kev (cve) VALUES (?)`, cve); err != nil {
		t.Fatal(err)
	}
	if runID != "" {
		if _, err := db.Exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, host TEXT, started_at TEXT, finished_at TEXT, record TEXT, report TEXT)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO runs (id, host) VALUES (?, 'this-endpoint')`, runID); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPullIntelRestoresThePreviousDatasetWhenInstallFails: an install that is
// interrupted after the old dataset was set aside must put the old dataset
// back. The endpoint never ends up without a usable dataset.
func TestPullIntelRestoresThePreviousDatasetWhenInstallFails(t *testing.T) {
	data, sum := buildTestSnapshot(t)
	srv := serveSnapshot(t, data, sum, false)
	defer srv.Close()
	cache := filepath.Join(t.TempDir(), "intel.db")
	writeCache(t, cache, "CVE-OLD", "")

	orig := renameFile
	failed := false
	renameFile = func(from, to string) error {
		if to == cache && !failed {
			failed = true
			return errors.New("injected interruption")
		}
		return orig(from, to)
	}
	t.Cleanup(func() { renameFile = orig })

	cfg := Config{Server: srv.URL, Token: "enrolled-token", AllowInsecureHTTP: true}
	if _, err := PullIntel(context.Background(), cfg, cache, nil); err == nil {
		t.Fatal("an interrupted install must be reported as a failure")
	}
	db, err := openSQLite(cache)
	if err != nil {
		t.Fatalf("no dataset left after a failed install: %v", err)
	}
	defer db.Close()
	var cve string
	if err := db.QueryRow(`SELECT cve FROM kev`).Scan(&cve); err != nil || cve != "CVE-OLD" {
		t.Fatalf("previous dataset not restored: %q %v", cve, err)
	}
}

// TestPullIntelKeepsLocalRunHistory: installing the shared snapshot must not
// erase this endpoint's own run history.
func TestPullIntelKeepsLocalRunHistory(t *testing.T) {
	data, sum := buildTestSnapshot(t)
	srv := serveSnapshot(t, data, sum, false)
	defer srv.Close()
	cache := filepath.Join(t.TempDir(), "intel.db")
	writeCache(t, cache, "CVE-OLD", "RUN-LOCAL")

	cfg := Config{Server: srv.URL, Token: "enrolled-token", AllowInsecureHTTP: true}
	if _, err := PullIntel(context.Background(), cfg, cache, nil); err != nil {
		t.Fatal(err)
	}
	db, err := openSQLite(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var runID string
	if err := db.QueryRow(`SELECT id FROM runs WHERE host = 'this-endpoint'`).Scan(&runID); err != nil || runID != "RUN-LOCAL" {
		t.Fatalf("local run history lost on install: %q %v", runID, err)
	}
	var cve string
	if err := db.QueryRow(`SELECT cve FROM kev`).Scan(&cve); err != nil || cve != "CVE-2026-0001" {
		t.Fatalf("snapshot content not installed: %q %v", cve, err)
	}
}

// TestQueuePathSeparatesIdentitiesSharingADirectory: two enrollments in one
// directory must not share pending reports, and the default keeps its queue.
func TestQueuePathSeparatesIdentitiesSharingADirectory(t *testing.T) {
	dir := t.TempDir()
	def := QueuePath(filepath.Join(dir, "agent.json"))
	if def != filepath.Join(dir, "queue") {
		t.Fatalf("default queue moved: %s", def)
	}
	east := QueuePath(filepath.Join(dir, "east.json"))
	west := QueuePath(filepath.Join(dir, "west.json"))
	if east == west || east == def || west == def {
		t.Fatalf("identities share a queue: default=%s east=%s west=%s", def, east, west)
	}
}
