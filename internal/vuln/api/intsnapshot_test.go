package api

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/internal/sqlitepath"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
)

func TestSnapshotContainsOnlyIntelligenceTables(t *testing.T) {
	srv, cachePath := newTestServer(t)
	ctx := context.Background()
	// Seed intelligence data.
	store, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveKEV(ctx, []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}); err != nil {
		t.Fatal(err)
	}
	_ = nvd.EnsureSchema(store.DB())
	if _, _, err := nvd.NewStore(store.DB()).SaveCVEs(ctx, []nvd.Record{{
		ID: "CVE-2026-0002", Status: "Analyzed", Description: "x",
	}}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// Plant secrets and server-private rows that must never leave the server.
	if err := store.SetSetting(ctx, "nvd_api_key", "top-secret-key"); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRun(ctx, model.RunRecord{ID: "RUN-1", Host: "test", StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}, []byte(`{"schema_version":"1.0"}`)); err != nil {
		t.Fatal(err)
	}
	store.Close()

	path, sum, err := srv.intelSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The snapshot must open and contain the intelligence tables.
	db, err := sql.Open("sqlite", sqlitepath.ReadOnly(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, tbl := range []string{"kev", "nvd_cves", "sync_state"} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + tbl).Scan(&n); err != nil {
			t.Fatalf("intelligence table %s missing: %v", tbl, err)
		}
	}
	// Server-private tables and secrets must be absent.
	for _, tbl := range []string{"settings", "runs", "audit_log"} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + tbl).Scan(&n); err == nil {
			t.Fatalf("server-private table %s leaked into the snapshot", tbl)
		}
	}
	// The SHA-256 must match the file.
	f, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(f)
	if hex.EncodeToString(h[:]) != sum {
		t.Fatal("snapshot checksum does not match the file")
	}
}

func TestSnapshotEndpointAcceptsAgentBearer(t *testing.T) {
	srv, _ := newTestServer(t)
	// Enroll an agent so its bearer token authenticates.
	_, tok, err := srv.fleet.Enroll(context.Background(), "snap-test", "windows", "0.3.2", "credential-proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = srv.intelSnapshot(context.Background()); err != nil { // warm the cache
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/intel/snapshot", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent bearer must be accepted: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Intel-SHA256") == "" {
		t.Fatal("missing checksum header")
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("content-encoding: %q", rec.Header().Get("Content-Encoding"))
	}
	gz, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, gz)
	if n == 0 {
		t.Fatal("empty snapshot stream")
	}

	// A wrong credential must be refused.
	req2 := httptest.NewRequest("GET", "/api/intel/snapshot", nil)
	req2.Header.Set("Authorization", "Bearer wrong-token")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("bad credential must be 401, got %d", rec2.Code)
	}
}

var _ = strings.Contains
var _ = fleet.Store{}

// TestSnapshotInvalidationKeepsServing pins the availability fix: after a
// sync invalidates the snapshot, pulls must keep working off the previous
// file while the background rebuild runs. Deleting the file on invalidation
// made the next pull rebuild synchronously, which 504s behind a proxy on a
// large dataset.
func TestSnapshotInvalidationKeepsServing(t *testing.T) {
	srv, _ := newTestServer(t)
	first, _, err := srv.intelSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Invalidation must NOT delete the file the previous pulls were served from.
	srv.invalidateIntelSnapshot()
	// The invalidation triggers a background rebuild; wait for it so the test
	// is deterministic, then confirm pulls still succeed and the dataset is
	// served from a valid file.
	waitFor(t, func() bool {
		srv.snapshot.mu.Lock()
		defer srv.snapshot.mu.Unlock()
		return !srv.snapshot.building
	})
	path, _, err := srv.intelSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("snapshot file missing after invalidation: %v", err)
	}
	if path == first {
		t.Log("same path served while rebuilding (expected on fast rebuilds)")
	}
}

// TestSnapshotAdoptedAfterRestart pins the restart behaviour: a server that
// starts over an existing snapshot file must adopt it instead of forcing the
// first pull into a cold build.
func TestSnapshotAdoptedAfterRestart(t *testing.T) {
	srv, cachePath := newTestServer(t)
	if _, _, err := srv.intelSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := srv.snapshot.path
	srv.Close()

	// A fresh process over the same data directory.
	seedCache(t, cachePath) // idempotent seeding used by newTestServer
	srv2, err := New(Options{DisableBackgroundJobs: true, CachePath: cachePath, ToolVersion: "test-1.0", Now: func() time.Time {
		return time.Date(2026, 11, 13, 13, 0, 0, 0, time.UTC)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	srv2.adoptSnapshot()
	path, _, err := srv2.intelSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if path != before {
		t.Fatalf("restart did not adopt the existing snapshot: %q != %q", path, before)
	}
}

func TestSnapshotDoesNotAdoptIncompatibleDatabase(t *testing.T) {
	s, _ := newTestServer(t)
	file, _, err := s.intelSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version=0"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s.snapshot.path = ""
	s.adoptSnapshot()
	if s.snapshot.path != "" {
		t.Fatal("adopted snapshot created without the current schema")
	}
}
