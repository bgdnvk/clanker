package fleet

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	_ "modernc.org/sqlite"
)

func TestLegacyDuplicateActiveHostsAreQuarantinedPreservingData(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(taskSchema); err != nil {
		t.Fatal(err)
	}
	// Two active rows for the same hostname (different case), plus a revoked row.
	if _, err := db.Exec(`INSERT INTO agents
		(id, host, os, version, token_hash, state, enrolled_at, last_seen, revoked)
		VALUES
		('AGT-old','Web01','linux','0.4.20','h-old','idle','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',0),
		('AGT-new','web01','linux','0.4.27','h-new','idle','2026-02-01T00:00:00Z','2026-02-01T00:00:00Z',0),
		('AGT-rev','WEB01','linux','0.4.10','h-rev','error','2025-01-01T00:00:00Z','2025-01-01T00:00:00Z',1)`); err != nil {
		t.Fatal(err)
	}
	st, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	agents, err := st.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 3 {
		t.Fatalf("expected all 3 rows preserved, got %d", len(agents))
	}
	active := 0
	var newest Agent
	for _, a := range agents {
		if !a.Revoked {
			active++
			newest = a
		}
	}
	if active != 1 || newest.ID != "AGT-new" {
		t.Fatalf("active=%d newest=%q", active, newest.ID)
	}
	// The unique partial index rejects a second active agent even via raw SQL.
	if _, err := db.Exec(`INSERT INTO agents
		(id, host, os, version, token_hash, state, enrolled_at, revoked)
		VALUES ('AGT-dup','WEB01','linux','0.4.27','h-dup','idle','2026-03-01T00:00:00Z',0)`); err == nil {
		t.Fatal("expected unique active host index to reject duplicate")
	}
}

func TestEnrollIsCaseInsensitiveAndConcurrencySafe(t *testing.T) {
	st, _ := newStore(t)
	ctx := context.Background()
	ag, token, err := st.Enroll(ctx, "Web01", "linux", "0.4.27", "")
	if err != nil {
		t.Fatal(err)
	}
	if enrolled, err := st.HostEnrolled(ctx, "web01"); err != nil || !enrolled {
		t.Fatalf("case variant HostEnrolled = %v, %v", enrolled, err)
	}
	if _, _, err := st.Enroll(ctx, "WEB01", "linux", "0.4.27", ""); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("case variant enroll err = %v, want ErrIdentityConflict", err)
	}
	// Re-enrollment with the existing credential resolves the same identity.
	again, newToken, err := st.Enroll(ctx, "web01", "linux", "0.4.27", token)
	if err != nil || again.ID != ag.ID || newToken == token {
		t.Fatalf("re-enroll: id=%q err=%v", again.ID, err)
	}

	// Concurrent fresh enrollments of one hostname produce exactly one agent.
	st2, _ := newStore(t)
	const workers = 8
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := st2.Enroll(context.Background(), "RaceHost", "linux", "0.4.27", "")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	success, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrIdentityConflict):
			conflicts++
		default:
			t.Fatalf("unexpected enroll error: %v", err)
		}
	}
	if success != 1 || conflicts != workers-1 {
		t.Fatalf("success=%d conflicts=%d", success, conflicts)
	}
	agents, err := st2.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, a := range agents {
		if !a.Revoked && a.Host == "RaceHost" {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("active RaceHost agents = %d", active)
	}
}
