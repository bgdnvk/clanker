package agent

import (
	"database/sql"

	"github.com/bgdnvk/clanker/internal/vuln/internal/sqlitepath"
)

// openSQLite opens a database file read-only for integrity verification.
func openSQLite(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", sqlitepath.ReadOnly(path)+"&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// openSQLiteRW opens a dataset for writing. It is used only where this process
// builds a new file (carrying local history into a fresh snapshot); reads of an
// installed dataset keep using the read-only opener above.
func openSQLiteRW(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}
