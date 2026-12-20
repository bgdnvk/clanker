package intel

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite (no cgo): the agent must cross-compile

	"github.com/bgdnvk/clanker/internal/vuln/model"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

// Store is the local intelligence + history cache.
//
// SQLite is used because the agent must work offline and on Windows/macOS
// without a service. Schema is created idempotently on open.
type Store struct {
	db   *sql.DB
	Path string
}

const schema = `
CREATE TABLE IF NOT EXISTS advisories (
  source      TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  modified    TEXT,
  published   TEXT,
  payload     TEXT NOT NULL,
  fetched_at  TEXT NOT NULL,
  PRIMARY KEY (source, advisory_id)
);
CREATE TABLE IF NOT EXISTS advisory_packages (
  ecosystem   TEXT NOT NULL,
  package     TEXT NOT NULL,
  source      TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  PRIMARY KEY (ecosystem, package, source, advisory_id)
);
CREATE INDEX IF NOT EXISTS idx_advisory_packages_pkg ON advisory_packages(ecosystem, package);
CREATE TABLE IF NOT EXISTS kev (
  cve         TEXT PRIMARY KEY,
  date_added  TEXT,
  vendor      TEXT,
  product     TEXT,
  name        TEXT,
  ransomware  TEXT,
  url         TEXT,
  fetched_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS epss (
  cve         TEXT PRIMARY KEY,
  score       REAL NOT NULL,
  percentile  REAL NOT NULL,
  model       TEXT,
  score_date  TEXT
);
CREATE TABLE IF NOT EXISTS sync_state (
  source      TEXT PRIMARY KEY,
  last_sync   TEXT NOT NULL,
  records     INTEGER NOT NULL DEFAULT 0,
  detail      TEXT
);
CREATE TABLE IF NOT EXISTS scan_jobs (
  id           TEXT PRIMARY KEY,
  kind         TEXT NOT NULL,
  status       TEXT NOT NULL,
  host         TEXT,
  started_at   TEXT NOT NULL,
  finished_at  TEXT,
  stage        TEXT,
  stage_detail TEXT,
  percent      INTEGER NOT NULL DEFAULT 0,
  error        TEXT,
  report_id    TEXT,
  request      TEXT
);
CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  seq    INTEGER PRIMARY KEY AUTOINCREMENT,
  at     TEXT NOT NULL,
  actor  TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  remote TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL DEFAULT '',
  hash      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, at);

CREATE TABLE IF NOT EXISTS runs (
  id          TEXT PRIMARY KEY,
  host        TEXT NOT NULL,
  started_at  TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  record      TEXT NOT NULL,
  report      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_host_finished ON runs(host, finished_at DESC, id DESC);

-- Materialized read model: derived, rebuildable projections of runs so
-- dashboard reads do not parse every historical report JSON on each request.
CREATE TABLE IF NOT EXISTS read_model_hosts (
  host           TEXT PRIMARY KEY,
  report_id      TEXT NOT NULL DEFAULT '',
  started_at     TEXT NOT NULL DEFAULT '',
  finished_at    TEXT NOT NULL DEFAULT '',
  tool_version   TEXT NOT NULL DEFAULT '',
  mode           TEXT NOT NULL DEFAULT '',
  os             TEXT NOT NULL DEFAULT '',
  os_version     TEXT NOT NULL DEFAULT '',
  arch           TEXT NOT NULL DEFAULT '',
  is_container   INTEGER NOT NULL DEFAULT 0,
  package_count  INTEGER NOT NULL DEFAULT 0,
  complete_state INTEGER NOT NULL DEFAULT -1,
  summary_json   TEXT NOT NULL,
  packages_json  TEXT NOT NULL DEFAULT '[]',
  updated_at     TEXT NOT NULL,
  -- Base aggregates over all projected findings (facets + host lists).
  finding_count       INTEGER NOT NULL DEFAULT 0,
  severity_critical   INTEGER NOT NULL DEFAULT 0,
  severity_high       INTEGER NOT NULL DEFAULT 0,
  severity_medium     INTEGER NOT NULL DEFAULT 0,
  severity_low        INTEGER NOT NULL DEFAULT 0,
  severity_unknown    INTEGER NOT NULL DEFAULT 0,
  eff_confirmed       INTEGER NOT NULL DEFAULT 0,
  eff_validated       INTEGER NOT NULL DEFAULT 0,
  eff_probable        INTEGER NOT NULL DEFAULT 0,
  eff_potential       INTEGER NOT NULL DEFAULT 0,
  eff_needs           INTEGER NOT NULL DEFAULT 0,
  eff_not_affected    INTEGER NOT NULL DEFAULT 0,
  cat_os              INTEGER NOT NULL DEFAULT 0,
  cat_application     INTEGER NOT NULL DEFAULT 0,
  cat_service         INTEGER NOT NULL DEFAULT 0,
  kev_count           INTEGER NOT NULL DEFAULT 0,
  fix_available       INTEGER NOT NULL DEFAULT 0,
  -- Asset-list aggregates (active = effective != not_affected).
  asset_findings      INTEGER NOT NULL DEFAULT 0,
  asset_actionable    INTEGER NOT NULL DEFAULT 0,
  asset_critical      INTEGER NOT NULL DEFAULT 0,
  asset_high          INTEGER NOT NULL DEFAULT 0,
  asset_kev           INTEGER NOT NULL DEFAULT 0,
  -- Overview aggregates (active findings, overview's actionable rule).
  ov_total            INTEGER NOT NULL DEFAULT 0,
  ov_actionable       INTEGER NOT NULL DEFAULT 0,
  ov_needs            INTEGER NOT NULL DEFAULT 0,
  ov_critical         INTEGER NOT NULL DEFAULT 0,
  ov_high             INTEGER NOT NULL DEFAULT 0,
  ov_medium           INTEGER NOT NULL DEFAULT 0,
  ov_low              INTEGER NOT NULL DEFAULT 0,
  ov_unknown          INTEGER NOT NULL DEFAULT 0,
  ov_kev              INTEGER NOT NULL DEFAULT 0,
  ov_app_findings     INTEGER NOT NULL DEFAULT 0,
  ov_app_actionable   INTEGER NOT NULL DEFAULT 0,
  ov_app_kev          INTEGER NOT NULL DEFAULT 0,
  ov_os_findings      INTEGER NOT NULL DEFAULT 0,
  ov_os_actionable    INTEGER NOT NULL DEFAULT 0,
  app_discovered      INTEGER NOT NULL DEFAULT 0,
  app_evaluated       INTEGER NOT NULL DEFAULT 0,
  app_unmapped        INTEGER NOT NULL DEFAULT 0,
  app_with_findings   INTEGER NOT NULL DEFAULT 0,
  app_nvd_missing     INTEGER NOT NULL DEFAULT 0,
  has_apps            INTEGER NOT NULL DEFAULT 0,
  limitations_json    TEXT NOT NULL DEFAULT '[]',
  errors_json         TEXT NOT NULL DEFAULT '[]',
  incomplete_json     TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_rm_hosts_finished ON read_model_hosts(finished_at DESC);
CREATE TABLE IF NOT EXISTS read_model_findings (
  id                TEXT PRIMARY KEY,
  host              TEXT NOT NULL,
  report_id         TEXT NOT NULL DEFAULT '',
  fingerprint       TEXT NOT NULL DEFAULT '',
  cve               TEXT NOT NULL DEFAULT '',
  asset             TEXT NOT NULL DEFAULT '',
  product           TEXT NOT NULL DEFAULT '',
  installed_version TEXT NOT NULL DEFAULT '',
  ecosystem         TEXT NOT NULL DEFAULT '',
  severity          TEXT NOT NULL DEFAULT '',
  affected          TEXT NOT NULL DEFAULT '',
  effective         TEXT NOT NULL DEFAULT '',
  category          TEXT NOT NULL DEFAULT '',
  kev               INTEGER NOT NULL DEFAULT 0,
  fixed_version     TEXT NOT NULL DEFAULT '',
  source            TEXT NOT NULL DEFAULT '',
  advisory_id       TEXT NOT NULL DEFAULT '',
  risk_score        REAL NOT NULL DEFAULT 0,
  epss_score        REAL NOT NULL DEFAULT -1,
  first_seen        TEXT NOT NULL DEFAULT '',
  last_seen         TEXT NOT NULL DEFAULT '',
  unverified        INTEGER NOT NULL DEFAULT 0,
  position          INTEGER NOT NULL DEFAULT 0,
  search_text       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS read_model_finding_rows (
  finding_id TEXT PRIMARY KEY,
  row_json   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rm_findings_host ON read_model_findings(host, position);
CREATE INDEX IF NOT EXISTS idx_rm_findings_effective ON read_model_findings(effective);
CREATE INDEX IF NOT EXISTS idx_rm_findings_severity ON read_model_findings(severity);
CREATE INDEX IF NOT EXISTS idx_rm_findings_category ON read_model_findings(category);
CREATE INDEX IF NOT EXISTS idx_rm_findings_kev ON read_model_findings(kev);
CREATE INDEX IF NOT EXISTS idx_rm_findings_risk ON read_model_findings(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_rm_findings_asset ON read_model_findings(asset);
CREATE INDEX IF NOT EXISTS idx_rm_findings_fix ON read_model_findings(fixed_version);
CREATE TABLE IF NOT EXISTS read_model_analyst (
  finding_id    TEXT PRIMARY KEY,
  applicability TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS read_model_pending (
  host       TEXT PRIMARY KEY,
  marked_at  TEXT NOT NULL,
  reason     TEXT NOT NULL DEFAULT '',
  attempts   INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS read_model_meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

-- Durable derivation outbox: one row per stored report. The receipt commit
-- writes it in the same transaction; derivation (remediation, Windows
-- diagnostics, trend snapshot, read-model refresh) is idempotent and retried
-- until done, and failures stay visible instead of only in warn logs.
CREATE TABLE IF NOT EXISTS report_derivations (
  report_id    TEXT PRIMARY KEY,
  host         TEXT NOT NULL DEFAULT '',
  status       TEXT NOT NULL DEFAULT 'pending',
  attempts     INTEGER NOT NULL DEFAULT 0,
  last_error   TEXT NOT NULL DEFAULT '',
  enqueued_at  TEXT NOT NULL,
  updated_at   TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_report_derivations_status ON report_derivations(status, updated_at);
`

// OpenStore opens (and initialises) the cache at path.
func OpenStore(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("cache path is empty")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create cache dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite writer; keeps the file portable across OSes
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialise cache: %w", err)
	}
	if err := migrateLegacyKeys(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate cache keys: %w", err)
	}
	if err := migrateAuditIntegrity(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate audit integrity: %w", err)
	}
	// The cache holds hostnames, installed packages, findings and token hashes. Its files
	// are readable only by the account running the service; umask is not a security
	// boundary we should be relying on.
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !os.IsNotExist(err) {
			db.Close()
			return nil, fmt.Errorf("restrict permissions on %s: %w", f, err)
		}
	}
	if err := schemapkg.Ensure(context.Background(), db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialise schema version: %w", err)
	}
	return &Store{db: db, Path: path}, nil
}

// AuditEntry is one durable record of who did what.
//
// Log lines rotate; this does not. Anything that changes ownership, workflow state,
// configuration or an external system goes here, so "who accepted this risk, and when"
// is answerable months later.
type AuditEntry struct {
	Seq      int64  `json:"seq"`
	At       string `json:"at"`
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Target   string `json:"target,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Remote   string `json:"remote,omitempty"`
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash,omitempty"`
}

// AppendAudit records one action. It never fails the caller's request: an audit write
// that cannot be stored is loud in the log, but refusing the work because the diary page
// is full would be worse.
func (s *Store) AppendAudit(ctx context.Context, e AuditEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var prev string
	err = tx.QueryRowContext(ctx, `SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err != nil || prev == "" {
		// Start from the previous row's hash if a legacy row exists with an
		// empty hash; migration fills legacy rows before new writes.
		if errors.Is(err, sql.ErrNoRows) {
			prev = ""
		}
	}
	e.PrevHash = prev
	e.Hash = auditEntryHash(prev, e.At, e.Actor, e.Action, e.Target, e.Detail, e.Remote)
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log
		(at, actor, action, target, detail, remote, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?)`,
		e.At, e.Actor, e.Action, e.Target, e.Detail, e.Remote, e.PrevHash, e.Hash); err != nil {
		return err
	}
	return tx.Commit()
}

func auditEntryHash(prev, at, actor, action, target, detail, remote string) string {
	h := sha256.New()
	// Length-prefix each field so boundary ambiguity cannot produce collisions.
	for _, field := range []string{prev, at, actor, action, target, detail, remote} {
		fmt.Fprintf(h, "%d:", len(field))
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// migrateAuditIntegrity adds the hash-chain columns to legacy databases,
// backfills any rows without a hash, and installs append-only triggers. The
// triggers make direct UPDATE/DELETE fail rather than silently rewriting the
// trail.
func migrateAuditIntegrity(db *sql.DB) error {
	for _, col := range [][2]string{
		{"prev_hash", "TEXT NOT NULL DEFAULT ''"},
		{"hash", "TEXT NOT NULL DEFAULT ''"},
	} {
		rows, err := db.Query(`SELECT name FROM pragma_table_info('audit_log')`)
		if err != nil {
			return err
		}
		found := false
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			if name == col[0] {
				found = true
			}
		}
		rows.Close()
		if !found {
			if _, err := db.Exec(fmt.Sprintf("ALTER TABLE audit_log ADD COLUMN %s %s", col[0], col[1])); err != nil {
				return err
			}
		}
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Temporarily remove triggers while backfilling legacy rows.
	_, _ = tx.Exec(`DROP TRIGGER IF EXISTS audit_log_no_update`)
	_, _ = tx.Exec(`DROP TRIGGER IF EXISTS audit_log_no_delete`)
	rows, err := tx.Query(`SELECT seq, at, actor, action, target, detail, remote, hash FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return err
	}
	type row struct {
		seq                                             int64
		at, actor, action, target, detail, remote, hash string
	}
	var auditRows []row
	needsBackfill := false
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.seq, &r.at, &r.actor, &r.action, &r.target, &r.detail, &r.remote, &r.hash); err != nil {
			rows.Close()
			return err
		}
		if r.hash == "" {
			needsBackfill = true
		}
		auditRows = append(auditRows, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if needsBackfill {
		prev := ""
		for _, r := range auditRows {
			h := auditEntryHash(prev, r.at, r.actor, r.action, r.target, r.detail, r.remote)
			if _, err := tx.Exec(`UPDATE audit_log SET prev_hash = ?, hash = ? WHERE seq = ?`, prev, h, r.seq); err != nil {
				return err
			}
			prev = h
		}
	}
	if _, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS audit_log_no_update
		BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END`); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
		BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END`); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifyAuditChain recomputes every row hash and fails at the first tampered
// or missing link. A clean legacy chain migrated at startup also verifies.
func (s *Store) VerifyAuditChain(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, at, actor, action, target, detail, remote, prev_hash, hash
		FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	prev := ""
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.Seq, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.Remote, &e.PrevHash, &e.Hash); err != nil {
			return err
		}
		expected := auditEntryHash(prev, e.At, e.Actor, e.Action, e.Target, e.Detail, e.Remote)
		if e.PrevHash != prev || e.Hash != expected {
			return fmt.Errorf("audit chain broken at seq %d", e.Seq)
		}
		prev = e.Hash
	}
	return rows.Err()
}

// ExportAudit returns every entry in chain order for export/verification.
func (s *Store) ExportAudit(ctx context.Context) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, at, actor, action, target, detail, remote, prev_hash, hash
		FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.Seq, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.Remote, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListAudit returns the newest entries first.
func (s *Store) ListAudit(ctx context.Context, limit int, action, actor string) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT seq, at, actor, action, target, detail, remote, prev_hash, hash FROM audit_log`
	var (
		where []string
		args  []any
	)
	if action != "" {
		where = append(where, "action = ?")
		args = append(args, action)
	}
	if actor != "" {
		where = append(where, "actor = ?")
		args = append(args, actor)
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ") // #nosec G202 -- only fixed SQL fragments are concatenated; filter values are parameterized
	}
	q += " ORDER BY seq DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.Seq, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.Remote, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AssessmentByID returns a stored assessment by its id (the receipt for a verification).
func (s *Store) AssessmentByID(ctx context.Context, id string) (model.RunRecord, model.Report, error) {
	var recPayload, reportPayload string
	err := s.db.QueryRowContext(ctx, `SELECT record, report FROM runs WHERE id = ?`, id).
		Scan(&recPayload, &reportPayload)
	if errors.Is(err, sql.ErrNoRows) {
		return model.RunRecord{}, model.Report{}, fmt.Errorf("%w %q", ErrNoAssessment, id)
	}
	if err != nil {
		return model.RunRecord{}, model.Report{}, err
	}
	var rec model.RunRecord
	if err := json.Unmarshal([]byte(recPayload), &rec); err != nil {
		return model.RunRecord{}, model.Report{}, err
	}
	var rep model.Report
	if err := json.Unmarshal([]byte(reportPayload), &rep); err != nil {
		return model.RunRecord{}, model.Report{}, err
	}
	return rec, rep, nil
}

// LatestReportFor returns the newest stored assessment for a host.
func (s *Store) LatestReportFor(ctx context.Context, host string) (model.RunRecord, model.Report, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM runs WHERE host = ? ORDER BY finished_at DESC LIMIT 1`, host).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return model.RunRecord{}, model.Report{}, fmt.Errorf("no assessment stored for %q", host)
	}
	if err != nil {
		return model.RunRecord{}, model.Report{}, err
	}
	return s.AssessmentByID(ctx, id)
}

// DB exposes the underlying handle for subsystems that own their own tables
// (the improvement engine). Sharing one connection keeps SQLite writes
// serialised across the whole process.
func (s *Store) DB() *sql.DB { return s.db }

// Close releases the database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// SaveAdvisories upserts advisories and their ecosystem/package index rows.
func (s *Store) SaveAdvisories(ctx context.Context, advs []Advisory) error {
	if len(advs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	upsert, err := tx.PrepareContext(ctx, `INSERT INTO advisories
		(source, advisory_id, modified, published, payload, fetched_at)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(source, advisory_id) DO UPDATE SET
		  modified=excluded.modified, published=excluded.published,
		  payload=excluded.payload, fetched_at=excluded.fetched_at`)
	if err != nil {
		return err
	}
	defer upsert.Close()
	index, err := tx.PrepareContext(ctx, `INSERT INTO advisory_packages
		(ecosystem, package, source, advisory_id) VALUES (?,?,?,?)
		ON CONFLICT DO NOTHING`)
	if err != nil {
		return err
	}
	defer index.Close()

	for _, a := range advs {
		payload, err := json.Marshal(a)
		if err != nil {
			return err
		}
		modified := nullTime(a.Modified)
		published := nullTime(a.Published)
		if _, err := upsert.ExecContext(ctx, a.Source, a.ID, modified, published, string(payload), a.FetchedAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		for _, aff := range a.Affected {
			if aff.Ecosystem == "" || aff.Name == "" {
				continue
			}
			if _, err := index.ExecContext(ctx, aff.Ecosystem, normalizeKey(aff.Name), a.Source, a.ID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

// AdvisoriesFor returns every cached advisory that mentions the package in the
// given ecosystem. Offline scans use this as their complete candidate set.
func (s *Store) AdvisoriesFor(ctx context.Context, ecosystem, name string) ([]Advisory, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.payload FROM advisory_packages p
		JOIN advisories a ON a.source = p.source AND a.advisory_id = p.advisory_id
		WHERE p.ecosystem = ? AND p.package = ?`, ecosystem, normalizeKey(name))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Advisory
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var a Advisory
		if err := json.Unmarshal([]byte(payload), &a); err != nil {
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AdvisoryByID loads a cached advisory.
func (s *Store) AdvisoryByID(ctx context.Context, id string) (Advisory, bool, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, `SELECT payload FROM advisories WHERE advisory_id = ? LIMIT 1`, id).Scan(&payload)
	if err == sql.ErrNoRows {
		return Advisory{}, false, nil
	}
	if err != nil {
		return Advisory{}, false, err
	}
	var a Advisory
	if err := json.Unmarshal([]byte(payload), &a); err != nil {
		return Advisory{}, false, err
	}
	return a, true, nil
}

// AdvisoryCount returns the number of cached advisories.
func (s *Store) AdvisoryCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM advisories`).Scan(&n)
	return n, err
}

// KEVEntry is one CISA Known Exploited Vulnerabilities record.
type KEVEntry struct {
	CVEID      string
	DateAdded  string
	Vendor     string
	Product    string
	Name       string
	Ransomware string
	URL        string
}

// SaveKEV replaces the KEV catalog.
func (s *Store) SaveKEV(ctx context.Context, entries []KEVEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO kev
		(cve, date_added, vendor, product, name, ransomware, url, fetched_at)
		VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(cve) DO UPDATE SET
		date_added=excluded.date_added, vendor=excluded.vendor, product=excluded.product,
		name=excluded.name, ransomware=excluded.ransomware, url=excluded.url,
		fetched_at=excluded.fetched_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.CVEID, e.DateAdded, e.Vendor, e.Product, e.Name, e.Ransomware, e.URL, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// KEVFor returns KEV metadata for a CVE.
func (s *Store) KEVFor(ctx context.Context, cve string) (*KEVEntry, bool, error) {
	var e KEVEntry
	err := s.db.QueryRowContext(ctx, `SELECT cve, COALESCE(date_added,''), COALESCE(vendor,''),
		COALESCE(product,''), COALESCE(name,''), COALESCE(ransomware,''), COALESCE(url,'')
		FROM kev WHERE cve = ?`, cve).Scan(&e.CVEID, &e.DateAdded, &e.Vendor, &e.Product, &e.Name, &e.Ransomware, &e.URL)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &e, true, nil
}

// KEVCount returns the number of cached KEV records.
func (s *Store) KEVCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kev`).Scan(&n)
	return n, err
}

// EPSSEntry is one FIRST EPSS estimate.
type EPSSEntry struct {
	CVE        string
	Score      float64
	Percentile float64
	Model      string
	ScoreDate  string
}

// SaveEPSS bulk-replaces the EPSS table.
func (s *Store) SaveEPSS(ctx context.Context, entries []EPSSEntry, chunk int) error {
	if chunk <= 0 {
		chunk = 5000
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM epss`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO epss (cve, score, percentile, model, score_date)
		VALUES (?,?,?,?,?) ON CONFLICT(cve) DO UPDATE SET
		score=excluded.score, percentile=excluded.percentile,
		model=excluded.model, score_date=excluded.score_date`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.CVE, e.Score, e.Percentile, e.Model, e.ScoreDate); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EPSSFor returns the cached EPSS estimate for a CVE.
func (s *Store) EPSSFor(ctx context.Context, cve string) (*EPSSEntry, bool, error) {
	var e EPSSEntry
	err := s.db.QueryRowContext(ctx, `SELECT cve, score, percentile, COALESCE(model,''), COALESCE(score_date,'')
		FROM epss WHERE cve = ?`, cve).Scan(&e.CVE, &e.Score, &e.Percentile, &e.Model, &e.ScoreDate)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &e, true, nil
}

// EPSSCount returns the number of cached EPSS rows.
func (s *Store) EPSSCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM epss`).Scan(&n)
	return n, err
}

// SyncInfo describes the last successful sync of one source.
type SyncInfo struct {
	Source   string
	LastSync time.Time
	Records  int
	Detail   string
}

// RecordSync stores sync metadata for a source.
func (s *Store) RecordSync(ctx context.Context, source string, records int, detail string) error {
	return s.RecordSyncAt(ctx, source, records, detail, time.Now().UTC())
}

// RecordSyncAt stores sync metadata with an explicit timestamp (tests and
// migration backfills).
func (s *Store) RecordSyncAt(ctx context.Context, source string, records int, detail string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sync_state (source, last_sync, records, detail)
		VALUES (?,?,?,?) ON CONFLICT(source) DO UPDATE SET
		last_sync=excluded.last_sync, records=excluded.records, detail=excluded.detail`,
		source, at.UTC().Format(time.RFC3339), records, detail)
	return err
}

// SyncStates returns all sync metadata.
func (s *Store) SyncStates(ctx context.Context) ([]SyncInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, last_sync, records, COALESCE(detail,'') FROM sync_state ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncInfo
	for rows.Next() {
		var si SyncInfo
		var last string
		if err := rows.Scan(&si.Source, &last, &si.Records, &si.Detail); err != nil {
			return nil, err
		}
		si.LastSync, _ = time.Parse(time.RFC3339, last)
		out = append(out, si)
	}
	return out, rows.Err()
}

// SaveRun stores a completed assessment for history and delta comparison.
func (s *Store) SaveRun(ctx context.Context, rec model.RunRecord, reportJSON []byte) error {
	return saveRun(ctx, s.db, rec, reportJSON)
}

// SaveRunTx commits the same history record alongside a fleet receipt.
func SaveRunTx(ctx context.Context, tx *sql.Tx, rec model.RunRecord, reportJSON []byte) error {
	return saveRun(ctx, tx, rec, reportJSON)
}

func saveRun(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, rec model.RunRecord, reportJSON []byte) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// A report ID belongs to the host that produced it. Another host reusing the
	// ID must not replace the stored report: the upsert only applies when the
	// existing row belongs to the same host.
	res, err := db.ExecContext(ctx, `INSERT INTO runs (id, host, started_at, finished_at, record, report)
		VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record, report=excluded.report
		WHERE runs.host = excluded.host`,
		rec.ID, rec.Host, rec.StartedAt.UTC().Format(time.RFC3339),
		rec.FinishedAt.UTC().Format(time.RFC3339), string(payload), string(reportJSON))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRunOwnedByAnotherHost
	}
	now := time.Now().UTC().Format(time.RFC3339)
	// Mark the host dirty in the same transaction/connection as the run write.
	// Read handlers project pending hosts before reading, so a crash or failed
	// projection is repaired and never rendered as a silent zero.
	if _, err := db.ExecContext(ctx, `INSERT INTO read_model_pending (host, marked_at, reason)
		VALUES (?,?,?) ON CONFLICT(host) DO UPDATE SET marked_at=excluded.marked_at, reason=excluded.reason`,
		rec.Host, now, "run "+rec.ID); err != nil {
		return fmt.Errorf("mark read model pending: %w", err)
	}
	// Enqueue derived-state repair in the same receipt transaction. Re-saving a
	// report resets a done row to pending so a changed payload is re-derived.
	if _, err := db.ExecContext(ctx, `INSERT INTO report_derivations
		(report_id, host, status, enqueued_at, updated_at)
		VALUES (?,?,'pending',?,?)
		ON CONFLICT(report_id) DO UPDATE SET
			host=excluded.host, status='pending', last_error='', completed_at=NULL, updated_at=excluded.updated_at`,
		rec.ID, rec.Host, rec.FinishedAt.UTC().Format(time.RFC3339), now); err != nil {
		return fmt.Errorf("enqueue report derivation: %w", err)
	}
	return nil
}

// UpdateReportWindowsDiagnostics updates only the Windows reconciliation counts
// on a stored report after remediation reconciliation. Finding history and all
// other report content remain untouched.
func (s *Store) UpdateReportWindowsDiagnostics(ctx context.Context, reportID string, reopened, remediated int) error {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT report FROM runs WHERE id = ?`, reportID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var rep model.Report
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		return err
	}
	if rep.WindowsDiagnostics == nil {
		return nil
	}
	rep.WindowsDiagnostics.Reopened = reopened
	rep.WindowsDiagnostics.Remediated = remediated
	payload, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE runs SET report = ? WHERE id = ?`, string(payload), reportID)
	return err
}

// ErrNoAssessment means no stored report has the requested id.
var ErrNoAssessment = errors.New("no assessment with id")

// ErrRunOwnedByAnotherHost means the report ID already belongs to a different host.
var ErrRunOwnedByAnotherHost = errors.New("report id already belongs to another endpoint")

// PreviousRun returns the most recent run for a host, excluding the given id.
func (s *Store) PreviousRun(ctx context.Context, host, excludeID string) (*model.RunRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT record FROM runs
		WHERE host = ? AND id <> ? ORDER BY finished_at DESC LIMIT 1`, host, excludeID)
	var payload string
	if err := row.Scan(&payload); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	var rec model.RunRecord
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// LatestRun returns the newest stored run for a host (empty host = any host).
func (s *Store) LatestRun(ctx context.Context, host string) (model.RunRecord, []byte, error) {
	row := s.db.QueryRowContext(ctx, `SELECT record, report FROM runs
		WHERE (? = '' OR host = ?) ORDER BY finished_at DESC LIMIT 1`, host, host)
	var recPayload, reportPayload string
	if err := row.Scan(&recPayload, &reportPayload); err != nil {
		return model.RunRecord{}, nil, err
	}
	var rec model.RunRecord
	if err := json.Unmarshal([]byte(recPayload), &rec); err != nil {
		return model.RunRecord{}, nil, err
	}
	return rec, []byte(reportPayload), nil
}

// normalizeKey lowercases package names for index lookups. Ecosystem-specific
// normalisation (PEP 503 etc.) happens in pkgurl; the store only needs a
// consistent case-insensitive key.
func normalizeKey(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// AuditActions lists the distinct actions recorded, for the filter menu.
func (s *Store) AuditActions(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT action FROM audit_log ORDER BY action`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ReportDerivation is one row of the derivation outbox.
type ReportDerivation struct {
	ReportID    string
	Host        string
	Status      string
	Attempts    int
	LastError   string
	UpdatedAt   string
	CompletedAt string
}

// BackfillReportDerivations enqueues every stored run that has no derivation
// row yet. Existing done rows are left alone, so startup repair is bounded to
// work that is actually outstanding.
func (s *Store) BackfillReportDerivations(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO report_derivations
		(report_id, host, status, enqueued_at, updated_at)
		SELECT id, host, 'pending', finished_at, finished_at FROM runs`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// EnsureReportDerivation inserts a pending row when one is missing (repair for
// legacy reports or duplicate receipts) and returns the current status.
func (s *Store) EnsureReportDerivation(ctx context.Context, reportID, host string) (string, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO report_derivations
		(report_id, host, status, enqueued_at, updated_at) VALUES (?,?,'pending',?,?)`,
		reportID, host, now, now); err != nil {
		return "", err
	}
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM report_derivations WHERE report_id = ?`, reportID).Scan(&status)
	return status, err
}

// PendingReportDerivations lists unfinished derivation rows oldest-first.
func (s *Store) PendingReportDerivations(ctx context.Context, limit int) ([]ReportDerivation, error) {
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT report_id, host, status, attempts,
		COALESCE(last_error,''), updated_at, COALESCE(completed_at,'')
		FROM report_derivations WHERE status <> 'done'
		ORDER BY updated_at, report_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportDerivation
	for rows.Next() {
		var d ReportDerivation
		if err := rows.Scan(&d.ReportID, &d.Host, &d.Status, &d.Attempts, &d.LastError, &d.UpdatedAt, &d.CompletedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkReportDerivationFailed records a derivation error and keeps the row in
// the retry queue (status 'failed' is selectable by the repair sweep).
func (s *Store) MarkReportDerivationFailed(ctx context.Context, reportID, errMsg string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if len(errMsg) > 2000 {
		errMsg = errMsg[:2000]
	}
	_, err := s.db.ExecContext(ctx, `UPDATE report_derivations
		SET status='failed', attempts=attempts+1, last_error=?, completed_at=NULL, updated_at=?
		WHERE report_id=?`, errMsg, now, reportID)
	return err
}

// MarkReportDerivationDone records successful derivation.
func (s *Store) MarkReportDerivationDone(ctx context.Context, reportID string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `UPDATE report_derivations
		SET status='done', last_error='', completed_at=?, updated_at=?
		WHERE report_id=?`, now, now, reportID)
	return err
}

// DerivationSummary reports unfinished/failed derivations for health surfaces.
func (s *Store) DerivationSummary(ctx context.Context) (pending, failed int, lastError string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN status <> 'done' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END),0),
		COALESCE(MAX(CASE WHEN status = 'failed' THEN last_error END),'')
		FROM report_derivations`).Scan(&pending, &failed, &lastError)
	return pending, failed, lastError, err
}

// PruneRuns deletes stored assessments older than cutoff (RFC3339) and returns how many
// went. Findings already derived from them stay: history is pruned, evidence in the work
// items is not.
func (s *Store) PruneRuns(ctx context.Context, cutoff string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	tableExists := func(name string) (bool, error) {
		var n int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
		return n > 0, err
	}
	hasDerivations, err := tableExists("report_derivations")
	if err != nil {
		return 0, err
	}
	hasSnapshots, err := tableExists("asset_vulnerability_snapshots")
	if err != nil {
		return 0, err
	}
	hasTasks, err := tableExists("agent_tasks")
	if err != nil {
		return 0, err
	}
	hasRemediation, err := tableExists("remediation_items")
	if err != nil {
		return 0, err
	}

	type candidate struct {
		id     string
		record string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, record FROM runs WHERE finished_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.record); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	removed := 0
	for _, c := range candidates {
		// Never delete a run whose derivations are still pending or failed:
		// dropping it would lose the remediation/trend work attached to it.
		if hasDerivations {
			var status string
			derr := tx.QueryRowContext(ctx, `SELECT status FROM report_derivations WHERE report_id = ?`, c.id).Scan(&status)
			if derr == nil && status != "done" {
				continue
			}
			if derr != nil && !errors.Is(derr, sql.ErrNoRows) {
				return 0, derr
			}
		}
		// Keep complete runs until their immutable trend snapshot exists, so a
		// failed snapshot/backfill can never turn into a permanently lost point.
		if hasSnapshots {
			var rec struct {
				Complete *bool `json:"complete"`
			}
			if json.Unmarshal([]byte(c.record), &rec) == nil && rec.Complete != nil && *rec.Complete {
				var snaps int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM asset_vulnerability_snapshots WHERE scan_id = ?`, c.id).Scan(&snaps); err != nil {
					return 0, err
				}
				if snaps == 0 {
					continue
				}
			}
		}
		// A verified remediation receipt is durable evidence; retain the run it
		// points at rather than erasing the proof.
		if hasRemediation {
			var verified int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_items WHERE verified_report_id = ?`, c.id).Scan(&verified); err != nil {
				return 0, err
			}
			if verified > 0 {
				continue
			}
		}
		// Clean non-proof references before deleting the run.
		if hasTasks {
			if _, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET report_id = '' WHERE report_id = ?`, c.id); err != nil {
				return 0, err
			}
		}
		if hasRemediation {
			if _, err := tx.ExecContext(ctx, `UPDATE remediation_items SET report_id = '' WHERE report_id = ?`, c.id); err != nil {
				return 0, err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM runs WHERE id = ?`, c.id); err != nil {
			return 0, err
		}
		removed++
	}
	if hasDerivations {
		if _, err := tx.ExecContext(ctx, `DELETE FROM report_derivations WHERE report_id NOT IN (SELECT id FROM runs)`); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return removed, nil
}

// BackupTo writes a consistent snapshot with VACUUM INTO.
//
// `cp` on a live SQLite database can capture a torn page; VACUUM INTO produces a file that
// is guaranteed to open. The snapshot is chmod 0600 because it contains the whole estate.
func (s *Store) BackupTo(ctx context.Context, path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// VACUUM INTO cannot set a file mode. Build the snapshot inside a private
	// 0700 temporary directory, chmod it to 0600, then link it into place so the
	// final path is never group/world readable even briefly.
	tmpDir, err := os.MkdirTemp(dir, ".backup-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	tmpPath := filepath.Join(tmpDir, "snapshot.db")
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := os.Link(tmpPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists", path)
		}
		return err
	}
	return nil
}

// migrateLegacyKeys repairs caches created before the tables declared primary
// keys. CREATE TABLE IF NOT EXISTS leaves the old shape untouched, and an
// upsert with ON CONFLICT then fails with "does not match any PRIMARY KEY or
// UNIQUE constraint". Unique indexes give SQLite the same conflict target while
// keeping every existing table and row.
func migrateLegacyKeys(db *sql.DB) error {
	migrations := []struct {
		table, index string
		cols         []string
	}{
		{"advisories", "idx_advisories_source_id", []string{"source", "advisory_id"}},
		{"advisory_packages", "idx_advisory_packages_pk", []string{"ecosystem", "package", "source", "advisory_id"}},
		{"kev", "idx_kev_pk", []string{"cve"}},
		{"epss", "idx_epss_pk", []string{"cve"}},
		{"sync_state", "idx_sync_state_pk", []string{"source"}},
	}
	for _, m := range migrations {
		cols := strings.Join(m.cols, ", ")
		create := fmt.Sprintf(`CREATE UNIQUE INDEX IF NOT EXISTS %s ON %s(%s)`, m.index, m.table, cols)
		if _, err := db.Exec(create); err == nil {
			continue
		} else if !strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			return fmt.Errorf("%s unique index: %w", m.table, err)
		}
		// Existing rows contain duplicates; keep the newest row per key and retry.
		if _, err := db.Exec(fmt.Sprintf(
			`DELETE FROM %s WHERE rowid NOT IN (SELECT MAX(rowid) FROM %s GROUP BY %s)`,
			m.table, m.table, cols)); err != nil {
			return fmt.Errorf("%s dedupe: %w", m.table, err)
		}
		if _, err := db.Exec(create); err != nil {
			return fmt.Errorf("%s unique index: %w", m.table, err)
		}
	}
	return nil
}
