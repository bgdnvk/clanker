package agent

import (
	"context"
	"database/sql"
	"fmt"
)

// LockConfig uses a separate, empty SQLite file for a process-scoped lock.
// The OS releases it on crash. It never holds the intelligence database.
func LockConfig(ctx context.Context, config, purpose string, waitMS int) (func(), error) {
	if config == "" {
		config = ConfigPath()
	}
	db, err := sql.Open("sqlite", fmt.Sprintf("%s.%s.lock?_pragma=busy_timeout(%d)", config, purpose, waitMS))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s lock unavailable: %w", purpose, err)
	}
	return func() {
		_, _ = db.Exec("ROLLBACK")
		_ = db.Close()
	}, nil
}
