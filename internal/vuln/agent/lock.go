package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/bgdnvk/clanker/internal/vuln/internal/sqlitepath"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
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

// WatcherRunning checks the same per-enrollment exclusive lock held by watch.
// A shared read never creates the file or takes a competing exclusive lock.
// Only SQLITE_BUSY is evidence of a holder, not a leftover file or an I/O error.
func WatcherRunning(ctx context.Context, config string) (bool, error) {
	if config == "" {
		return false, errors.New("no enrollment path")
	}
	path := config + ".watch.lock"
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	db, err := sql.Open("sqlite", sqlitepath.ReadOnly(path)+"&_pragma=busy_timeout(0)")
	if err != nil {
		return false, err
	}
	defer db.Close()
	var count int
	err = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&count)
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_BUSY {
		return true, nil
	}
	return false, err
}
