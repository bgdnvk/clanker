package schema

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "test.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestFreshDatabaseIsStampedAndIdempotent(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if err := Ensure(ctx, db); err != nil {
		t.Fatal(err)
	}
	v, err := Version(ctx, db)
	if err != nil || v != CurrentVersion {
		t.Fatalf("version = %d, err = %v", v, err)
	}
	// Running again changes nothing and adds no duplicate rows.
	if err := Ensure(ctx, db); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != len(DefaultMigrations) {
		t.Fatalf("ledger rows = %d", rows)
	}
}

func TestLegacyDatabaseIsBaselineStamped(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	// Simulate a pre-versioning database: application tables exist, no ledger.
	if _, err := db.Exec(`CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
		INSERT INTO settings (k, v) VALUES ('keep', 'value')`); err != nil {
		t.Fatal(err)
	}
	if v, err := Version(ctx, db); err != nil || v != 0 {
		t.Fatalf("legacy version = %d, %v", v, err)
	}
	if err := Ensure(ctx, db); err != nil {
		t.Fatal(err)
	}
	v, err := Version(ctx, db)
	if err != nil || v != CurrentVersion {
		t.Fatalf("migrated version = %d, %v", v, err)
	}
	var val string
	if err := db.QueryRow(`SELECT v FROM settings WHERE k = 'keep'`).Scan(&val); err != nil || val != "value" {
		t.Fatalf("legacy data lost: %q %v", val, err)
	}
}

func TestNewerDatabaseFailsClosed(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.Exec(createLedger); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations (version, name, applied_at)
		VALUES (?, 'future', '2027-01-01T00:00:00Z')`, CurrentVersion+1); err != nil {
		t.Fatal(err)
	}
	if err := CheckNotNewer(ctx, db); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("CheckNotNewer = %v, want ErrNewerSchema", err)
	}
	if err := Ensure(ctx, db); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("Ensure = %v, want ErrNewerSchema", err)
	}
}

func TestFailedMigrationRollsBackPartialWork(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	migrations := []Migration{
		{Version: 1, Name: "create a", Apply: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `CREATE TABLE a (id INTEGER PRIMARY KEY)`)
			return err
		}},
		{Version: 2, Name: "create b then fail", Apply: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `CREATE TABLE b (id INTEGER PRIMARY KEY)`); err != nil {
				return err
			}
			return errors.New("boom")
		}},
	}
	if err := EnsureWith(ctx, db, 2, migrations); err == nil {
		t.Fatal("expected migration failure")
	}
	// Neither table nor ledger may survive the failed transaction.
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('a','b')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("partial migration tables survived: %d", tables)
	}
	if v, err := Version(ctx, db); err != nil || v != 0 {
		t.Fatalf("version advanced after failed migration: %d %v", v, err)
	}
}

func TestNewerPragmaFailsClosed(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", CurrentVersion+1)); err != nil {
		t.Fatal(err)
	}
	if err := CheckNotNewer(ctx, db); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("CheckNotNewer on newer pragma = %v, want ErrNewerSchema", err)
	}
}
