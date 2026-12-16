package agent

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/nvd"
	_ "modernc.org/sqlite"
)

// buildTestSnapshot creates a valid SQLite database the pull client can
// install.
func buildTestSnapshot(t *testing.T) ([]byte, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "src.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE kev (cve TEXT PRIMARY KEY, date_added TEXT)`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kev VALUES ('CVE-2026-0001', '2026-11-01')`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func serveSnapshot(t *testing.T, data []byte, sum string, mutated bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		payload := data
		h := sum
		if mutated {
			// Flip one byte so the committed hash no longer matches.
			payload = append([]byte(nil), data...)
			payload[100] ^= 0xFF
		}
		w.Header().Set("X-Intel-SHA256", h)
		w.Header().Set("X-Intel-Built-At", time.Now().UTC().Format(time.RFC3339))
		// Without this header the client cannot know the body is gzip.
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write(payload)
		_ = gz.Close()
	}))
}

func TestPullIntelInstallsVerifiedSnapshot(t *testing.T) {
	data, sum := buildTestSnapshot(t)
	srv := serveSnapshot(t, data, sum, false)
	defer srv.Close()

	cache := filepath.Join(t.TempDir(), "intel #1.db")
	cfg := Config{Server: srv.URL, Token: "enrolled-token", AllowInsecureHTTP: true}
	res, err := PullIntel(context.Background(), cfg, cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Pulled || res.SHA256 != sum {
		t.Fatalf("pull result: %+v", res)
	}
	// The installed cache must open and hold the data.
	db, err := openSQLite(cache)
	if err != nil {
		t.Fatalf("installed snapshot does not open: %v", err)
	}
	defer db.Close()
	var cve string
	if err := db.QueryRow(`SELECT cve FROM kev`).Scan(&cve); err != nil || cve != "CVE-2026-0001" {
		t.Fatalf("snapshot content: %q %v", cve, err)
	}
	// No temp files may remain.
	entries, _ := os.ReadDir(filepath.Dir(cache))
	for _, e := range entries {
		if len(e.Name()) > len(".intel-pull-") && e.Name()[:len(".intel-pull-")] == ".intel-pull-" {
			t.Fatalf("staging file left behind: %s", e.Name())
		}
	}
}

func TestPullIntelRefusesChecksumMismatch(t *testing.T) {
	data, sum := buildTestSnapshot(t)
	srv := serveSnapshot(t, data, sum, true) // mutated payload, original hash
	defer srv.Close()

	cache := filepath.Join(t.TempDir(), "intel.db")
	// Pre-existing dataset must survive the refused pull.
	if err := os.WriteFile(cache, []byte("old dataset"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Server: srv.URL, Token: "enrolled-token", AllowInsecureHTTP: true}
	_, err := PullIntel(context.Background(), cfg, cache, nil)
	if err == nil {
		t.Fatal("a mismatched checksum must refuse the snapshot")
	}
	got, _ := os.ReadFile(cache)
	if string(got) != "old dataset" {
		t.Fatalf("the previous dataset must survive a refused pull, got %q", got)
	}
}

func TestPullIntelRequiresEnrollment(t *testing.T) {
	res, err := PullIntel(context.Background(), Config{}, filepath.Join(t.TempDir(), "x.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pulled || res.Reason == "" {
		t.Fatalf("an unenrolled agent must refuse with a reason: %+v", res)
	}
	_ = fmt.Sprintf
}

// TestPullIntelAbortsAStalledDownload: a connection that stops delivering
// bytes must fail the pull instead of blocking the watcher forever. Before the
// stall detector existed, this hung until the process was killed.
func TestPullIntelAbortsAStalledDownload(t *testing.T) {
	origStall, origTotal := stallTimeout, pullTotalTimeout
	stallTimeout, pullTotalTimeout = 300*time.Millisecond, 10*time.Second
	t.Cleanup(func() { stallTimeout, pullTotalTimeout = origStall, origTotal })

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Intel-SHA256", strings.Repeat("a", 64))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("partial-bytes"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-release // never finishes: the connection is half-open
	}))
	defer func() { close(release); srv.Close() }()

	cache := filepath.Join(t.TempDir(), "intel.db")
	cfg := Config{Server: srv.URL, Token: "enrolled-token", AllowInsecureHTTP: true}
	done := make(chan error, 1)
	go func() {
		_, err := PullIntel(context.Background(), cfg, cache, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a stalled download must be reported as a failure")
		}
		if !strings.Contains(err.Error(), "stalled") {
			t.Fatalf("error does not explain the stall: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("PullIntel blocked on a stalled connection")
	}
	if _, err := os.Stat(cache); err == nil {
		t.Fatal("a failed pull must not install a partial dataset")
	}
}

func TestPullIntelKeepsUsableCVEsOnEmptyRefresh(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "intel.db")
	db, err := openSQLiteRW(cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := nvd.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	ns := nvd.NewStore(db)
	now := time.Now().UTC().Truncate(time.Second)
	ctx := t.Context()
	seq, err := ns.RecordSyncStart(ctx, "cves", "full", time.Time{}, time.Time{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ns.SaveCVEs(ctx, []nvd.Record{{ID: "CVE-2026-0001", Status: "Analyzed"}}, now); err != nil {
		t.Fatal(err)
	}
	if err := ns.RecordSyncFinish(ctx, seq, "ok", 1, 1, 0, 0, "", now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	data, sum := buildTestSnapshot(t)
	srv := serveSnapshot(t, data, sum, false)
	defer srv.Close()
	_, err = PullIntel(ctx, Config{Server: srv.URL, Token: "test"}, cache, nil)
	if err == nil || !strings.Contains(err.Error(), "snapshot CVE data") {
		t.Fatalf("refresh: %v", err)
	}
	if last, err := SnapshotCVETime(ctx, cache); err != nil || !last.Equal(now) {
		t.Fatalf("previous intelligence lost: %v %v", last, err)
	}
}
