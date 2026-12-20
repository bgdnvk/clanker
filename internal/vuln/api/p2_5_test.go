package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
	_ "modernc.org/sqlite"
)

func TestNewRecordsSchemaVersionAndRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "intel.db")
	srv, err := New(Options{CachePath: cache, ToolVersion: "test", DisableBackgroundJobs: true})
	if err != nil {
		t.Fatal(err)
	}
	v, err := schemapkg.Version(context.Background(), srv.store.DB())
	srv.Close()
	if err != nil || v != schemapkg.CurrentVersion {
		t.Fatalf("recorded schema version = %d, err = %v", v, err)
	}

	newer := filepath.Join(dir, "newer.db")
	db, err := sql.Open("sqlite", newer+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations VALUES (?, 'future', '2027-01-01T00:00:00Z')`, schemapkg.CurrentVersion+1); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := New(Options{CachePath: newer, ToolVersion: "test", DisableBackgroundJobs: true}); !errors.Is(err, schemapkg.ErrNewerSchema) {
		t.Fatalf("New on newer schema = %v, want ErrNewerSchema", err)
	}
}

func TestLegacyFixtureMigratesAndPreservesData(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "legacy.db")
	db, err := sql.Open("sqlite", cache+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
		INSERT INTO settings (k, v) VALUES ('release_base', 'https://example.invalid/tag/v1');`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	srv, err := New(Options{CachePath: cache, ToolVersion: "test", DisableBackgroundJobs: true})
	if err != nil {
		t.Fatalf("legacy fixture failed to open: %v", err)
	}
	defer srv.Close()
	v, err := schemapkg.Version(context.Background(), srv.store.DB())
	if err != nil || v != schemapkg.CurrentVersion {
		t.Fatalf("migrated schema version = %d, err = %v", v, err)
	}
	got, ok, err := srv.store.Setting(context.Background(), "release_base")
	if err != nil || !ok || got != "https://example.invalid/tag/v1" {
		t.Fatalf("legacy setting lost: %q %v %v", got, ok, err)
	}
}

func TestBackupRestoresIntoFreshServer(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "intel.db")
	srv, err := New(Options{
		CachePath: cache, ToolVersion: "test", Token: "dash-token",
		BackupDir: filepath.Join(dir, "backups"), DisableBackgroundJobs: true,
		Getenv: func(string) string { return "" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-9100", "critical", "SCAN-RESTORE-1")
	rec := request(t, srv.Handler(), "POST", "/api/maintenance/backup", "", dash())
	if rec.Code != 200 {
		t.Fatalf("backup = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode/err = %v %v", info, err)
	}

	// Restore: point a new server at the snapshot file; it must open, pass the
	// schema version check, and serve the backed-up finding.
	restored, err := New(Options{
		CachePath: out.Path, ToolVersion: "test", Token: "dash-token",
		DisableBackgroundJobs: true, Getenv: func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("restore did not open: %v", err)
	}
	defer restored.Close()
	var overview overviewResponse
	r := request(t, restored.Handler(), "GET", "/api/overview", "", dash())
	if r.Code != 200 {
		t.Fatalf("restored overview = %d: %s", r.Code, r.Body.String())
	}
	if err := json.Unmarshal(r.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if !overview.HasData || overview.Metrics.Total < 1 {
		t.Fatalf("restored snapshot lost findings: %+v", overview)
	}
}
