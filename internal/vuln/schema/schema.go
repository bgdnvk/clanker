// Package schema coordinates database schema versions for the shared cache
// database. Individual stores still own their idempotent table setup; this
// package records the version those migrations produced, refuses a database
// written by a newer server, and runs registered upgrades in one transaction.
package schema

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// CurrentVersion is the schema version this build understands. Increment it
// whenever a migration in DefaultMigrations changes the database shape.
const CurrentVersion = 1

// ErrNewerSchema means the database was written by a newer Clanker Guard build.
// Guessing at an unknown schema risks corrupting data, so startup fails closed.
var ErrNewerSchema = errors.New("database schema is newer than this server supports")

// ErrTooNewVersion is returned when a migration list would jump past the target.
type Migration struct {
	Version int
	Name    string
	Apply   func(context.Context, *sql.Tx) error
}

// DefaultMigrations are the ordered, idempotent upgrades owned by the
// coordinator. Version 1 is the baseline: the stores' own CREATE/ALTER
// migrations establish the current tables, then this row records the version.
var DefaultMigrations = []Migration{
	{Version: 1, Name: "baseline schema ledger", Apply: func(context.Context, *sql.Tx) error { return nil }},
}

const createLedger = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  applied_at TEXT NOT NULL
)`

// CheckNotNewer fails when an existing schema_migrations ledger records a
// version newer than this build. It does not create the ledger.
func CheckNotNewer(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("schema: nil database")
	}
	// Refuse a database stamped by a newer binary. Both the PRAGMA and the
	// ledger are consulted so a database touched by either convention fails
	// closed instead of being silently misread.
	var pragma int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&pragma); err != nil {
		return fmt.Errorf("read schema pragma: %w", err)
	}
	if pragma > CurrentVersion {
		return newerError(pragma)
	}
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&exists); err != nil {
		return fmt.Errorf("inspect schema ledger: %w", err)
	}
	if exists == 0 {
		return nil
	}
	var current int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if current > CurrentVersion {
		return newerError(current)
	}
	return nil
}

func newerError(found int) error {
	return fmt.Errorf("%w: database schema version %d is newer than this server supports (%d); upgrade the server or restore the pre-upgrade backup",
		ErrNewerSchema, found, CurrentVersion)
}

// Version reports the highest recorded schema version (0 when absent).
func Version(ctx context.Context, db *sql.DB) (int, error) {
	var pragma int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&pragma); err != nil {
		return 0, err
	}
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&exists); err != nil {
		return 0, err
	}
	if exists == 0 {
		return pragma, nil
	}
	var v int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	if pragma > v {
		v = pragma
	}
	return v, nil
}

// Ensure applies DefaultMigrations up to CurrentVersion.
func Ensure(ctx context.Context, db *sql.DB) error {
	return EnsureWith(ctx, db, CurrentVersion, DefaultMigrations)
}

// EnsureWith runs pending migrations in a single transaction and records each
// version. A failure rolls the whole upgrade back, leaving the version ledger
// untouched so the next startup can retry safely.
func EnsureWith(ctx context.Context, db *sql.DB, target int, migrations []Migration) error {
	if db == nil {
		return errors.New("schema: nil database")
	}
	if target <= 0 {
		target = CurrentVersion
	}
	if err := CheckNotNewer(ctx, db); err != nil {
		return err
	}
	// Read-only fast path: once the ledger and PRAGMA are at the target, do not
	// open a write transaction. Concurrent store opens then never contend on the
	// schema marker.
	var ledgerExists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&ledgerExists); err != nil {
		return fmt.Errorf("inspect schema ledger: %w", err)
	}
	if ledgerExists > 0 {
		currentVersion, verr := Version(ctx, db)
		if verr != nil {
			return fmt.Errorf("read schema version: %w", verr)
		}
		if currentVersion == target {
			return nil
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin schema transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, createLedger); err != nil {
		return fmt.Errorf("create schema ledger: %w", err)
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if current > target {
		return newerError(current)
	}
	ordered := append([]Migration(nil), migrations...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Version < ordered[j].Version })
	for _, m := range ordered {
		if m.Version <= current {
			continue
		}
		if m.Version > target {
			return fmt.Errorf("migration version %d exceeds target %d", m.Version, target)
		}
		if m.Apply != nil {
			if err := m.Apply(ctx, tx); err != nil {
				return fmt.Errorf("schema migration %d (%s): %w", m.Version, m.Name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, applied_at)
			VALUES (?, ?, ?)`, m.Version, m.Name, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return fmt.Errorf("record schema version %d: %w", m.Version, err)
		}
		current = m.Version
	}
	if current < target {
		return fmt.Errorf("no migrations registered up to schema version %d (highest is %d)", target, current)
	}
	// Keep PRAGMA user_version in sync as a second, SQLite-native marker.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", target)); err != nil {
		return fmt.Errorf("record schema pragma: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema migrations: %w", err)
	}
	return nil
}
