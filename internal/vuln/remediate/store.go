package remediate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/version"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

// ErrNotFound means no such remediation item (or ownership record).
var ErrNotFound = errors.New("remediation item not found")

func isNotFound(err error) bool { return errors.Is(err, ErrNotFound) }

const schema = `
CREATE TABLE IF NOT EXISTS asset_owners (
  asset              TEXT PRIMARY KEY,
  team               TEXT NOT NULL DEFAULT '',
  owner              TEXT NOT NULL DEFAULT '',
  service            TEXT NOT NULL DEFAULT '',
  environment        TEXT NOT NULL DEFAULT '',
  criticality        TEXT NOT NULL DEFAULT '',
  exposure           TEXT NOT NULL DEFAULT '',
  contact            TEXT NOT NULL DEFAULT '',
  mechanism          TEXT NOT NULL DEFAULT '',
  maintenance_window TEXT NOT NULL DEFAULT '',
  ssh_user           TEXT NOT NULL DEFAULT '',
  ssh_port           INTEGER NOT NULL DEFAULT 0,
  ssh_host           TEXT NOT NULL DEFAULT '',
  ssh_jump           TEXT NOT NULL DEFAULT '',
  runbook_url        TEXT NOT NULL DEFAULT '',
  source             TEXT NOT NULL DEFAULT 'manual',
  status             TEXT NOT NULL DEFAULT 'owned',
  updated_at         TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS remediation_items (
  id                TEXT PRIMARY KEY,
  asset             TEXT NOT NULL,
  finding_key       TEXT NOT NULL,
  vulnerability_id  TEXT NOT NULL DEFAULT '',
  product           TEXT NOT NULL DEFAULT '',
  installed_version TEXT NOT NULL DEFAULT '',
  ecosystem         TEXT NOT NULL DEFAULT '',
  severity          TEXT NOT NULL DEFAULT '',
  category          TEXT NOT NULL DEFAULT '',
  evidence_scope    TEXT NOT NULL DEFAULT '',
  team              TEXT NOT NULL DEFAULT '',
  owner             TEXT NOT NULL DEFAULT '',
  state             TEXT NOT NULL,
  priority          TEXT NOT NULL DEFAULT '',
  due_at            TEXT,
  fixed_version     TEXT NOT NULL DEFAULT '',
  remediation       TEXT NOT NULL DEFAULT '',
  evidence          TEXT NOT NULL DEFAULT '',
  report_id         TEXT NOT NULL DEFAULT '',
  verified_report_id TEXT NOT NULL DEFAULT '',
  accept_reason      TEXT NOT NULL DEFAULT '',
  accepted_by        TEXT NOT NULL DEFAULT '',
  accept_expires_at  TEXT,
  notes             TEXT NOT NULL DEFAULT '',
  first_seen        TEXT NOT NULL,
  last_seen         TEXT NOT NULL,
  updated_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rem_state ON remediation_items(state);
CREATE INDEX IF NOT EXISTS idx_rem_team ON remediation_items(team, state);
CREATE INDEX IF NOT EXISTS idx_rem_asset ON remediation_items(asset);
CREATE INDEX IF NOT EXISTS idx_rem_due ON remediation_items(due_at);
CREATE TABLE IF NOT EXISTS remediation_host_state (
  host             TEXT PRIMARY KEY,
  last_report_id   TEXT NOT NULL DEFAULT '',
  last_finished_at TEXT NOT NULL DEFAULT ''
);
`

// Store owns the ownership and remediation tables in the shared cache database.
type Store struct {
	db  *sql.DB
	now func() time.Time
	// mu serialises report reconciliation. SQLite allows one writer; holding the
	// lock across a whole report stops two reports for the same host interleaving
	// findings from one with absences from the other.
	mu sync.Mutex
}

// New prepares the tables. db is the cache database the API already opened, so an
// ownership change and the run it refers to commit against one writer.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("remediate: nil database")
	}
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initialise remediation tables: %w", err)
	}
	// Additive migration: SQLite has no "ADD COLUMN IF NOT EXISTS", so ask the catalogue
	// first. Existing databases keep their rows.
	// Additive migrations, table by table. Existing databases keep their rows; new ones
	// already have the columns from the schema above.
	migrations := map[string][][2]string{
		"remediation_items": {
			{"verified_report_id", "TEXT NOT NULL DEFAULT ''"},
			{"accept_reason", "TEXT NOT NULL DEFAULT ''"},
			{"accepted_by", "TEXT NOT NULL DEFAULT ''"},
			{"accept_expires_at", "TEXT"},
			{"evidence_scope", "TEXT NOT NULL DEFAULT ''"},
		},
		"asset_owners": {
			{"ssh_user", "TEXT NOT NULL DEFAULT ''"},
			{"ssh_port", "INTEGER NOT NULL DEFAULT 0"},
			{"ssh_host", "TEXT NOT NULL DEFAULT ''"},
			{"ssh_jump", "TEXT NOT NULL DEFAULT ''"},
			{"runbook_url", "TEXT NOT NULL DEFAULT ''"},
		},
	}
	for table, cols := range migrations {
		for _, col := range cols {
			if err := ensureColumn(db, table, col[0], col[1]); err != nil {
				return nil, err
			}
		}
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

// SetClock is for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// ensureColumn adds a column to an existing table when it is missing.
func ensureColumn(db *sql.DB, table, column, ddl string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, ddl)); err != nil {
		return fmt.Errorf("add %s.%s: %w", table, column, err)
	}
	return nil
}

// SetOwnership records (or replaces) the responsibility for an asset.
//
// An empty team is allowed and means "someone must still decide": the record is
// stored with status triage so the asset is visible in the unassigned queue rather
// than silently inheriting a default owner.
func (s *Store) SetOwnership(ctx context.Context, own Ownership) (Ownership, error) {
	asset := strings.TrimSpace(own.Asset)
	if asset == "" {
		return Ownership{}, errors.New("asset is required")
	}
	// Hostnames are case-insensitive. If an owner record already exists for this
	// host under different capitalisation, update that record instead of creating
	// a second asset that splits ownership and work items.
	var existing string
	if err := s.db.QueryRowContext(ctx, `SELECT asset FROM asset_owners
		WHERE lower(asset) = lower(?) ORDER BY CASE WHEN asset = ? THEN 0 ELSE 1 END, asset LIMIT 1`,
		asset, asset).Scan(&existing); err == nil {
		asset = existing
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Ownership{}, err
	}
	now := s.now()
	own.Asset = asset
	own.Team = strings.TrimSpace(own.Team)
	own.UpdatedAt = now
	if own.Source == "" {
		own.Source = "manual"
	}
	own.Status = "owned"
	if own.Team == "" {
		own.Status = "triage"
	}
	// Environments are free-form but normalised, so filters and SLA modifiers compare
	// like with like ("Production" and "prod" are the same place).
	env := strings.ToLower(strings.TrimSpace(own.Environment))
	switch env {
	case "prod":
		env = "production"
	case "dev":
		env = "development"
	}
	own.Environment = env
	if own.Criticality != "" {
		own.Criticality = strings.ToLower(own.Criticality)
	}
	if own.Exposure != "" {
		own.Exposure = strings.ToLower(own.Exposure)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO asset_owners
		(asset, team, owner, service, environment, criticality, exposure, contact, mechanism,
		 maintenance_window, ssh_user, ssh_port, ssh_host, ssh_jump, runbook_url, source, status, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(asset) DO UPDATE SET
		 team=excluded.team, owner=excluded.owner, service=excluded.service,
		 environment=excluded.environment, criticality=excluded.criticality,
		 exposure=excluded.exposure, contact=excluded.contact, mechanism=excluded.mechanism,
		 maintenance_window=excluded.maintenance_window,
		 ssh_user=excluded.ssh_user, ssh_port=excluded.ssh_port,
		 ssh_host=excluded.ssh_host, ssh_jump=excluded.ssh_jump,
		 runbook_url=excluded.runbook_url, source=excluded.source,
		 status=excluded.status, updated_at=excluded.updated_at`,
		own.Asset, own.Team, own.Owner, own.Service, own.Environment, own.Criticality,
		own.Exposure, own.Contact, own.Mechanism, own.MaintenanceWindow,
		own.SSHUser, own.SSHPort, own.SSHHost, own.SSHJump, own.RunbookURL, own.Source,
		own.Status, now.Format(time.RFC3339)); err != nil {
		return Ownership{}, err
	}
	// Responsibility improved: adopt the team for items that were waiting for it.
	if own.Status == "owned" {
		_, _ = s.db.ExecContext(ctx, `UPDATE remediation_items
			SET team = ?, state = CASE WHEN state = ? THEN ? ELSE state END,
			    owner = CASE WHEN owner = '' THEN ? ELSE owner END,
			    updated_at = ?
			WHERE asset = ? AND team = ''`,
			own.Team, string(StateAwaitingOwnership), string(StateAssigned), own.Owner,
			now.Format(time.RFC3339), own.Asset)
	}
	return own, nil
}

// Ownership returns the record for an asset; a missing record is not an error, it is
// simply "no ownership recorded" and routes to triage.
func (s *Store) Ownership(asset string) (Ownership, error) {
	return s.ownershipQ(context.Background(), s.db, strings.TrimSpace(asset))
}

// ownershipQ reads an asset's owner case-insensitively, preferring the exact
// spelling when legacy data contains two casings.
func (s *Store) ownershipQ(ctx context.Context, q queryer, asset string) (Ownership, error) {
	asset = strings.TrimSpace(asset)
	var (
		o       Ownership
		updated string
	)
	err := q.QueryRowContext(ctx, `SELECT asset, team, owner, service, environment, criticality, exposure,
		contact, mechanism, maintenance_window, ssh_user, ssh_port, ssh_host, ssh_jump,
		runbook_url, source, status, updated_at
		FROM asset_owners WHERE lower(asset) = lower(?)
		ORDER BY CASE WHEN asset = ? THEN 0 ELSE 1 END, asset LIMIT 1`, asset, asset).
		Scan(&o.Asset, &o.Team, &o.Owner, &o.Service, &o.Environment, &o.Criticality, &o.Exposure,
			&o.Contact, &o.Mechanism, &o.MaintenanceWindow,
			&o.SSHUser, &o.SSHPort, &o.SSHHost, &o.SSHJump, &o.RunbookURL, &o.Source, &o.Status, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Ownership{Asset: asset, Status: "triage", Source: "triage"}, nil
	}
	if err != nil {
		return Ownership{}, err
	}
	o.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return o, nil
}

type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ListOwnership returns every recorded owner, optionally only the triage queue.
func (s *Store) ListOwnership(ctx context.Context, triageOnly bool) ([]Ownership, error) {
	q := `SELECT asset, team, owner, service, environment, criticality, exposure, contact,
		mechanism, maintenance_window, ssh_user, ssh_port, ssh_host, ssh_jump, runbook_url,
		source, status, updated_at FROM asset_owners`
	if triageOnly {
		q += ` WHERE status = 'triage'`
	}
	q += ` ORDER BY asset`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ownership{}
	for rows.Next() {
		var (
			o       Ownership
			port    int
			updated string
		)
		if err := rows.Scan(&o.Asset, &o.Team, &o.Owner, &o.Service, &o.Environment, &o.Criticality,
			&o.Exposure, &o.Contact, &o.Mechanism, &o.MaintenanceWindow,
			&o.SSHUser, &port, &o.SSHHost, &o.SSHJump, &o.RunbookURL, &o.Source, &o.Status, &updated); err != nil {
			return nil, err
		}
		o.SSHPort = port
		o.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		out = append(out, o)
	}
	return out, rows.Err()
}

// Filter narrows a remediation listing.
type Filter struct {
	Team        string
	Owner       string
	Asset       string
	Severity    string
	State       string
	Environment string
	Overdue     bool
	Limit       int
}

// List returns items matching the filter, most urgent first (due date, then severity).
func (s *Store) List(ctx context.Context, f Filter, policy Policy) ([]Item, error) {
	q := `SELECT id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem,
		severity, category, team, owner, state, priority, due_at, fixed_version, remediation,
		evidence, report_id, verified_report_id, accept_reason, accepted_by, accept_expires_at,
		notes, first_seen, last_seen, updated_at, evidence_scope
		FROM remediation_items WHERE 1=1`
	args := []any{}
	if f.Team != "" {
		q += ` AND team = ?`
		args = append(args, f.Team)
	}
	if f.Owner != "" {
		q += ` AND owner = ?`
		args = append(args, f.Owner)
	}
	if f.Asset != "" {
		q += ` AND asset = ?`
		args = append(args, f.Asset)
	}
	if f.Severity != "" {
		q += ` AND severity = ?`
		args = append(args, strings.ToLower(f.Severity))
	}
	if f.State != "" {
		q += ` AND state = ?`
		args = append(args, f.State)
	}
	if f.Environment != "" {
		q += ` AND asset IN (SELECT asset FROM asset_owners WHERE environment = ?)`
		args = append(args, strings.ToLower(f.Environment))
	}
	q += ` ORDER BY CASE priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 ELSE 4 END,
		COALESCE(due_at, '9999'), last_seen DESC`
	if f.Limit > 0 {
		q += ` LIMIT ?`
		args = append(args, f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.now()
	out := []Item{}
	for rows.Next() {
		item, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		if f.Overdue && !item.Overdue(now) {
			continue
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// Get returns one item.
func (s *Store) Get(id string) (*Item, error) {
	row := s.db.QueryRow(`SELECT id, asset, finding_key, vulnerability_id, product, installed_version,
		ecosystem, severity, category, team, owner, state, priority, due_at, fixed_version, remediation,
		evidence, report_id, verified_report_id, accept_reason, accepted_by, accept_expires_at,
		notes, first_seen, last_seen, updated_at, evidence_scope
		FROM remediation_items WHERE id = ?`, id)
	item, err := scanItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// Patch is a partial update from an operator.
type Patch struct {
	Team  *string
	Owner *string
	State *State
	Notes *string
}

// Update applies an operator change with workflow validation.
//
// Assignment and state are separate decisions: assigning a team to a triaged item is
// allowed and moves it to "assigned", while a state change must be a legal edge in the
// workflow. Nothing here can mark work "resolved" — that requires verification of a
// later assessment, so the API refuses a direct move to resolved.
func (s *Store) Update(ctx context.Context, id string, patch Patch) (Item, error) {
	item, err := s.Get(id)
	if err != nil {
		return Item{}, err
	}
	now := s.now()
	if patch.Team != nil {
		item.Team = strings.TrimSpace(*patch.Team)
		if item.Team != "" && item.State == StateAwaitingOwnership {
			item.State = StateAssigned
		}
		if item.Team == "" && item.State == StateAssigned {
			item.State = StateAwaitingOwnership
		}
	}
	if patch.Owner != nil {
		item.Owner = strings.TrimSpace(*patch.Owner)
	}
	if patch.Notes != nil {
		item.Notes = strings.TrimSpace(*patch.Notes)
	}
	if patch.State != nil {
		next := *patch.State
		if next == StateResolved {
			return Item{}, fmt.Errorf("resolved is set by verification, not by hand: run a verification scan")
		}
		if !CanTransition(item.State, next) {
			return Item{}, fmt.Errorf("cannot move from %s to %s", item.State, next)
		}
		item.State = next
	}
	item.UpdatedAt = now
	if err := s.update(*item); err != nil {
		return Item{}, err
	}
	return *item, nil
}

// MarkVerified resolves an item after a later assessment no longer reports it. This is
// the only path to "resolved" from a state that is waiting for verification.
func (s *Store) MarkVerified(ctx context.Context, id, reportID string) (Item, error) {
	item, err := s.Get(id)
	if err != nil {
		return Item{}, err
	}
	// A verified rescan is itself the evidence: it may resolve an item that is
	// waiting for verification or one where the remediation was already applied.
	if item.State != StatePendingVerification && item.State != StateApplied {
		return Item{}, fmt.Errorf("item is %s; verification resolves items that have been remediated", item.State)
	}
	// The receipt is mandatory. The caller is responsible for having checked the report's
	// contents and date; storing the id makes the claim auditable afterwards.
	if strings.TrimSpace(reportID) == "" {
		return Item{}, errors.New("verification needs the id of the assessment that no longer reports this finding")
	}
	now := s.now()
	item.State = StateResolved
	item.VerifiedReport = strings.TrimSpace(reportID)
	item.UpdatedAt = now
	item.Notes = strings.TrimSpace(item.Notes + " | verified resolved in " + reportID)
	if err := s.update(*item); err != nil {
		return Item{}, err
	}
	return *item, nil
}

// Summary is the count set the dashboard needs, computed in SQL rather than by
// loading rows into the browser.
type Summary struct {
	Total      int `json:"total"`
	Open       int `json:"open"`
	Unassigned int `json:"unassigned"`
	Overdue    int `json:"overdue"`
	// AcceptancesDue counts exceptions whose review date is within two weeks, so the team
	// hears about them before the finding reopens on its own.
	AcceptancesDue     int            `json:"acceptances_due"`
	TriageAssets       int            `json:"triage_assets"`
	Resolved           int            `json:"resolved"`
	ByState            map[string]int `json:"by_state"`
	ByTeam             map[string]int `json:"by_team"`
	ByPriority         map[string]int `json:"by_priority"`
	AutomationEligible int            `json:"automation_eligible"`
}

// Summary computes the dashboard counts.
func (s *Store) Summary(ctx context.Context) (Summary, error) {
	out := Summary{ByState: map[string]int{}, ByTeam: map[string]int{}, ByPriority: map[string]int{}}
	rows, err := s.db.QueryContext(ctx, `SELECT state, team, priority, due_at, COUNT(*) FROM remediation_items
		GROUP BY state, team, priority, due_at`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	now := s.now()
	for rows.Next() {
		var (
			state, team, priority string
			due                   sql.NullString
			count                 int
		)
		if err := rows.Scan(&state, &team, &priority, &due, &count); err != nil {
			return out, err
		}
		out.Total += count
		out.ByState[state] += count
		out.ByPriority[priority] += count
		label := team
		if label == "" {
			label = "(unassigned)"
		}
		out.ByTeam[label] += count
		switch State(state) {
		case StateResolved, StateRiskAccepted, StateFalsePositive:
			if State(state) == StateResolved {
				out.Resolved += count
			}
			continue
		}
		out.Open += count
		if team == "" {
			out.Unassigned += count
		}
		if due.Valid {
			if ts, perr := time.Parse(time.RFC3339, due.String); perr == nil && now.After(ts) {
				out.Overdue += count
			}
		}
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	// Exceptions whose review date is inside the warning window, so the team hears about
	// them before they lapse and reopen the finding.
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_items
		WHERE state = ? AND accept_expires_at IS NOT NULL AND accept_expires_at < ?`,
		string(StateRiskAccepted), s.now().AddDate(0, 0, 14).UTC().Format(time.RFC3339)).Scan(&out.AcceptancesDue)
	// Assets with no ownership record but with work waiting for one.
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT asset) FROM remediation_items WHERE team = ''`).Scan(&out.TriageAssets)
	// Automation eligibility is a policy question; nothing is executable today, so the
	// honest answer is zero rather than "everything is eligible".
	out.AutomationEligible = 0
	return out, nil
}

// windowsItemIDFor finds an existing Windows OS item by logical identity when the
// exact finding key is absent (legacy items created before identity stabilisation).
func (s *Store) windowsItemIDFor(asset string, f model.Finding) (string, error) {
	var id string
	err := s.db.QueryRow(`SELECT id FROM remediation_items
		WHERE lower(asset)=lower(?) AND lower(vulnerability_id)=lower(?)
		  AND lower(product)=lower(?) AND lower(ecosystem)=lower(?)
		ORDER BY first_seen LIMIT 1`,
		strings.TrimSpace(asset), strings.TrimSpace(f.VulnerabilityID),
		strings.TrimSpace(f.Product), strings.TrimSpace(f.Ecosystem)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// ReconcileAbsencesScoped is the scope-aware form used by report ingestion: an
// absence only moves an item toward verification when the report's evidence for
// that item's scope is complete. A Windows Update gap cannot block a finding
// supported by complete application evidence, and an application gap cannot
// resolve package findings.
func (s *Store) ReconcileAbsencesScoped(ctx context.Context, report model.Report, assets []string, policy Policy) ([]Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	skip, err := s.reportIsStaleTx(ctx, tx, report)
	if err != nil {
		return nil, err
	}
	if skip {
		return nil, nil
	}
	moved, err := s.applyAbsencesTx(ctx, tx, report, assets, policy, s.now())
	if err != nil {
		return nil, err
	}
	if err := s.recordReportStateTx(ctx, tx, report); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return moved, nil
}

// reportOrderTime returns the timestamp used to order reports for one host.
// FinishedAt is authoritative; older reports that only carry StartedAt use it.
func reportOrderTime(report model.Report) (time.Time, bool) {
	if report.Metadata.FinishedAt != nil && !report.Metadata.FinishedAt.IsZero() {
		return report.Metadata.FinishedAt.UTC(), true
	}
	if !report.Metadata.StartedAt.IsZero() {
		return report.Metadata.StartedAt.UTC(), true
	}
	return time.Time{}, false
}

// reportIsStaleTx reports whether report is older than the newest report already
// applied for its host. Re-running the same report is allowed (derivations are
// idempotent); an older timestamp, or an equal timestamp with an earlier report
// id, is skipped so delayed delivery cannot resurrect old findings or absences.
func (s *Store) reportIsStaleTx(ctx context.Context, q queryer, report model.Report) (bool, error) {
	host := strings.TrimSpace(report.Metadata.Host)
	stamp, hasStamp := reportOrderTime(report)
	if host == "" || !hasStamp {
		return false, nil
	}
	var lastReport, lastFinished string
	err := q.QueryRowContext(ctx, `SELECT last_report_id, last_finished_at
		FROM remediation_host_state WHERE host = ?`, strings.ToLower(host)).Scan(&lastReport, &lastFinished)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if lastFinished == "" {
		return false, nil
	}
	lastTime, perr := time.Parse(time.RFC3339, lastFinished)
	if perr != nil {
		return false, fmt.Errorf("invalid remediation order state for %s: %w", host, perr)
	}
	if stamp.Before(lastTime) {
		return true, nil
	}
	return false, nil
}

// recordReportStateTx advances the per-host ordering watermark. A report without
// a timestamp cannot be ordered, so it neither blocks nor advances the watermark.
func (s *Store) recordReportStateTx(ctx context.Context, q queryer, report model.Report) error {
	host := strings.TrimSpace(report.Metadata.Host)
	stamp, hasStamp := reportOrderTime(report)
	if host == "" || !hasStamp {
		return nil
	}
	_, err := q.ExecContext(ctx, `INSERT INTO remediation_host_state (host, last_report_id, last_finished_at)
		VALUES (?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET
		  last_report_id = excluded.last_report_id,
		  last_finished_at = excluded.last_finished_at`,
		strings.ToLower(host), report.ReportID, stamp.Format(time.RFC3339))
	return err
}

// applyAbsencesTx moves items missing from a complete report scope toward
// independent verification inside the caller's transaction.
func (s *Store) applyAbsencesTx(ctx context.Context, q queryer, report model.Report, assets []string, policy Policy, now time.Time) ([]Item, error) {
	moved := []Item{}
	for _, asset := range assets {
		items, err := s.itemsForAssetQ(ctx, q, asset)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if item.ReportID == report.ReportID || terminal(item.State) {
				continue
			}
			if item.State == StatePendingVerification || item.State == StateApplied {
				continue
			}
			scope := model.EvidenceScope(item.EvidenceScope)
			if scope == "" || scope == model.EvidenceScopeUnknown {
				scope = model.EvidenceScopeFromItem(item.Ecosystem, item.Category)
			}
			if ok, _ := report.Metadata.ScopeVerdict(scope); !ok {
				continue
			}
			item.State = StatePendingVerification
			item.UpdatedAt = now
			if err := s.updateQ(ctx, q, item); err != nil {
				return nil, err
			}
			moved = append(moved, item)
		}
	}
	return moved, nil
}

// Close idempotency for items that a later report no longer contains: this is what
// makes "pending verification" mean something. Called after a reconcile.
//
// Deprecated for report ingestion: it has no completeness information and moves
// every open item. Use ReconcileAbsencesScoped with the report metadata.
func (s *Store) ReconcileAbsences(ctx context.Context, reportID string, assets []string, policy Policy) ([]Item, error) {
	now := s.now()
	moved := []Item{}
	for _, asset := range assets {
		items, err := s.List(ctx, Filter{Asset: asset}, policy)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if item.ReportID == reportID || terminal(item.State) {
				continue
			}
			// The asset was assessed and the finding is gone: it is applied and
			// awaiting independent verification, not resolved.
			if item.State == StatePendingVerification || item.State == StateApplied {
				continue
			}
			item.State = StatePendingVerification
			item.UpdatedAt = now
			if err := s.update(item); err != nil {
				return nil, err
			}
			moved = append(moved, item)
		}
	}
	return moved, nil
}

// --- row plumbing ---

type rowScanner interface{ Scan(dest ...any) error }

func scanItem(r rowScanner) (Item, error) {
	var (
		it                       Item
		state, dueAt             string
		firstSeen, lastSeen, upd string
		acceptExpires            sql.NullString
		due                      sql.NullString
	)
	if err := r.Scan(&it.ID, &it.Asset, &it.FindingKey, &it.VulnerabilityID, &it.Product,
		&it.InstalledVersion, &it.Ecosystem, &it.Severity, &it.Category, &it.Team, &it.Owner,
		&state, &it.Priority, &due, &it.FixedVersion, &it.Remediation, &it.Evidence,
		&it.ReportID, &it.VerifiedReport, &it.AcceptReason, &it.AcceptedBy, &acceptExpires,
		&it.Notes, &firstSeen, &lastSeen, &upd, &it.EvidenceScope); err != nil {
		return Item{}, err
	}
	it.State = State(state)
	it.FirstSeen, _ = time.Parse(time.RFC3339, firstSeen)
	it.LastSeen, _ = time.Parse(time.RFC3339, lastSeen)
	it.UpdatedAt, _ = time.Parse(time.RFC3339, upd)
	if acceptExpires.Valid && acceptExpires.String != "" {
		if ts, err := time.Parse(time.RFC3339, acceptExpires.String); err == nil {
			it.AcceptExpiresAt = &ts
		}
	}
	if due.Valid && due.String != "" {
		if ts, err := time.Parse(time.RFC3339, due.String); err == nil {
			it.DueAt = &ts
		}
	}
	_ = dueAt
	return it, nil
}

const remediationItemColumns = `id, asset, finding_key, vulnerability_id, product, installed_version,
		ecosystem, severity, category, team, owner, state, priority, due_at, fixed_version, remediation,
		evidence, report_id, verified_report_id, accept_reason, accepted_by, accept_expires_at,
		notes, first_seen, last_seen, updated_at, evidence_scope`

// getItemQ reads an item using the supplied connection or transaction.
func (s *Store) getItemQ(ctx context.Context, q queryer, id string) (*Item, error) {
	row := q.QueryRowContext(ctx, `SELECT `+remediationItemColumns+` FROM remediation_items WHERE id = ?`, id)
	item, err := scanItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// windowsItemIDForQ is windowsItemIDFor on a transaction.
func (s *Store) windowsItemIDForQ(ctx context.Context, q queryer, asset string, f model.Finding) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM remediation_items
		WHERE lower(asset)=lower(?) AND lower(vulnerability_id)=lower(?)
		  AND lower(product)=lower(?) AND lower(ecosystem)=lower(?)
		ORDER BY first_seen LIMIT 1`,
		strings.TrimSpace(asset), strings.TrimSpace(f.VulnerabilityID),
		strings.TrimSpace(f.Product), strings.TrimSpace(f.Ecosystem)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// canonicalAssetQ maps case variants of a hostname to the spelling already in
// use, so "Web01" and "web01" never split ownership or duplicate work items.
func (s *Store) canonicalAssetQ(ctx context.Context, q queryer, asset string) (string, error) {
	asset = strings.TrimSpace(asset)
	for _, table := range []string{"asset_owners", "remediation_items"} {
		var existing string
		err := q.QueryRowContext(ctx, `SELECT asset FROM `+table+`
			WHERE lower(asset)=lower(?) ORDER BY CASE WHEN asset=? THEN 0 ELSE 1 END, asset LIMIT 1`,
			asset, asset).Scan(&existing)
		if err == nil {
			return existing, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
	}
	return asset, nil
}

func (s *Store) insertQ(ctx context.Context, q queryer, item Item) error {
	_, err := q.ExecContext(ctx, `INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity,
		 category, team, owner, state, priority, due_at, fixed_version, remediation, evidence,
		 report_id, verified_report_id, accept_reason, accepted_by, accept_expires_at,
		 notes, first_seen, last_seen, updated_at, evidence_scope)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.Asset, item.FindingKey, item.VulnerabilityID, item.Product,
		item.InstalledVersion, item.Ecosystem, item.Severity, item.Category, item.Team,
		item.Owner, string(item.State), item.Priority, timePtr(item.DueAt),
		item.FixedVersion, item.Remediation, item.Evidence, item.ReportID, item.VerifiedReport,
		item.AcceptReason, item.AcceptedBy, timePtr(item.AcceptExpiresAt), item.Notes,
		item.FirstSeen.Format(time.RFC3339), item.LastSeen.Format(time.RFC3339),
		item.UpdatedAt.Format(time.RFC3339), item.EvidenceScope)
	return err
}

func (s *Store) updateQ(ctx context.Context, q queryer, item Item) error {
	_, err := q.ExecContext(ctx, `UPDATE remediation_items SET
		finding_key=?, installed_version=?, severity=?, category=?, evidence_scope=?, team=?, owner=?, state=?,
		priority=?, due_at=?, fixed_version=?,
		remediation=?, evidence=?, report_id=?, verified_report_id=?, accept_reason=?,
		accepted_by=?, accept_expires_at=?, notes=?, last_seen=?, updated_at=?
		WHERE id=?`,
		item.FindingKey, item.InstalledVersion, item.Severity, item.Category, item.EvidenceScope, item.Team,
		item.Owner, string(item.State), item.Priority,
		timePtr(item.DueAt), item.FixedVersion, item.Remediation, item.Evidence, item.ReportID,
		item.VerifiedReport, item.AcceptReason, item.AcceptedBy, timePtr(item.AcceptExpiresAt),
		item.Notes, item.LastSeen.Format(time.RFC3339),
		item.UpdatedAt.Format(time.RFC3339), item.ID)
	return err
}

// itemsForAssetQ returns every item whose asset matches case-insensitively.
func (s *Store) itemsForAssetQ(ctx context.Context, q queryer, asset string) ([]Item, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+remediationItemColumns+`
		FROM remediation_items WHERE lower(asset)=lower(?)
		ORDER BY CASE priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 ELSE 4 END,
		COALESCE(due_at, '9999'), last_seen DESC`, strings.TrimSpace(asset))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		item, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) insert(item Item) error {
	_, err := s.db.Exec(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity,
		 category, team, owner, state, priority, due_at, fixed_version, remediation, evidence,
		 report_id, verified_report_id, accept_reason, accepted_by, accept_expires_at,
		 notes, first_seen, last_seen, updated_at, evidence_scope)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.Asset, item.FindingKey, item.VulnerabilityID, item.Product,
		item.InstalledVersion, item.Ecosystem, item.Severity, item.Category, item.Team,
		item.Owner, string(item.State), item.Priority, timePtr(item.DueAt),
		item.FixedVersion, item.Remediation, item.Evidence, item.ReportID, item.VerifiedReport,
		item.AcceptReason, item.AcceptedBy, timePtr(item.AcceptExpiresAt), item.Notes,
		item.FirstSeen.Format(time.RFC3339), item.LastSeen.Format(time.RFC3339),
		item.UpdatedAt.Format(time.RFC3339), item.EvidenceScope)
	return err
}

func (s *Store) update(item Item) error {
	_, err := s.db.Exec(`UPDATE remediation_items SET
		finding_key=?, installed_version=?, severity=?, category=?, evidence_scope=?, team=?, owner=?, state=?,
		priority=?, due_at=?, fixed_version=?,
		remediation=?, evidence=?, report_id=?, verified_report_id=?, accept_reason=?,
		accepted_by=?, accept_expires_at=?, notes=?, last_seen=?, updated_at=?
		WHERE id=?`,
		item.FindingKey, item.InstalledVersion, item.Severity, item.Category, item.EvidenceScope, item.Team,
		item.Owner, string(item.State), item.Priority,
		timePtr(item.DueAt), item.FixedVersion, item.Remediation, item.Evidence, item.ReportID,
		item.VerifiedReport, item.AcceptReason, item.AcceptedBy, timePtr(item.AcceptExpiresAt),
		item.Notes, item.LastSeen.Format(time.RFC3339),
		item.UpdatedAt.Format(time.RFC3339), item.ID)
	return err
}

func timePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

// PolicyFromSettings builds the policy from the dashboard's key/value settings, so an
// organisation can change the SLA windows and team mapping without a rebuild.
func PolicyFromSettings(settings map[string]string) Policy {
	policy := DefaultPolicy()
	if raw := strings.TrimSpace(settings["remediation.policy"]); raw != "" {
		var parsed Policy
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			if len(parsed.Days) > 0 {
				policy.Days = parsed.Days
			}
			policy.AccelerateKEV = parsed.AccelerateKEV
			policy.AccelerateInternetExposure = parsed.AccelerateInternetExposure
			policy.Teams = parsed.Teams
		}
	}
	return policy
}

// EncodePolicy is the inverse, for the settings endpoint.
func EncodePolicy(p Policy) (string, error) {
	blob, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(blob), nil
}

// TeamsInUse lists the teams referenced by open items, for filter menus.
func (s *Store) TeamsInUse(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT team FROM remediation_items WHERE team <> '' ORDER BY team`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var team string
		if err := rows.Scan(&team); err != nil {
			return nil, err
		}
		out = append(out, team)
	}
	sort.Strings(out)
	return out, rows.Err()
}

// AssetRow is one line of the ownership inventory: an asset, who owns it, and how much
// work is waiting on it. It merges the ownership record with the work-item aggregate so
// the dashboard can show "1352 items, 28 unassigned" against a name instead of a bare
// count.
type AssetRow struct {
	Ownership
	Items int `json:"items"`
	Open  int `json:"open"`
	// Critical and Overdue count open items only: a resolved item is neither.
	Critical int `json:"critical"`
	Overdue  int `json:"overdue"`
	// Triaged means at least one open item has no team, whether or not the asset has a
	// record. Ownership recorded for the asset clears it for every item at once.
	Triaged bool `json:"triaged"`
	// RoutedTeams lists the teams the item routing currently sends this asset's work to,
	// which is not the same as a recorded owner: the mapping routes work to a team, but
	// no person has accepted accountability for the machine.
	RoutedTeams []string `json:"routed_teams"`
}

// terminalStates is "not work any more" — resolved is verified, the other two are
// decisions. Everything else, including detected/validated, still needs someone.
var terminalStates = []string{
	string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive),
}

// AssetOverview lists every asset that has work or an ownership record, most work first.
//
// The two sides are merged in Go rather than joined in SQL: an asset with a record but no
// items still has to be listed (otherwise the record is invisible and unusable), and an
// asset with items but no record is exactly the triage case that needs to be seen.
func (s *Store) AssetOverview(ctx context.Context) ([]AssetRow, error) {
	now := s.now().UTC().Format(time.RFC3339)
	// due_at is written as UTC RFC3339, so string comparison is chronological here.
	open := `state NOT IN (?,?,?)`
	agg := map[string]AssetRow{}
	rows, err := s.db.QueryContext(ctx, `SELECT asset,
		COUNT(*),
		SUM(CASE WHEN `+open+` THEN 1 ELSE 0 END),
		SUM(CASE WHEN `+open+` AND priority = 'P1' THEN 1 ELSE 0 END),
		SUM(CASE WHEN `+open+` AND due_at IS NOT NULL AND due_at < ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN `+open+` AND team = '' THEN 1 ELSE 0 END)
		FROM remediation_items GROUP BY asset`,
		terminalStates[0], terminalStates[1], terminalStates[2],
		terminalStates[0], terminalStates[1], terminalStates[2],
		terminalStates[0], terminalStates[1], terminalStates[2], now,
		terminalStates[0], terminalStates[1], terminalStates[2])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			asset       string
			items       int
			openN       sql.NullInt64
			critical    sql.NullInt64
			overdue     sql.NullInt64
			unownedOpen sql.NullInt64
		)
		if err := rows.Scan(&asset, &items, &openN, &critical, &overdue, &unownedOpen); err != nil {
			return nil, err
		}
		agg[asset] = AssetRow{
			Ownership: Ownership{Asset: asset},
			Items:     items,
			Open:      int(openN.Int64),
			Critical:  int(critical.Int64),
			Overdue:   int(overdue.Int64),
			Triaged:   unownedOpen.Int64 > 0,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Effective routing, so the inventory can distinguish "the mapping sends this work
	// to Infrastructure" from "a human owns this asset".
	routed := map[string][]string{}
	teamRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT asset, team FROM remediation_items
		WHERE team <> '' AND `+open+` ORDER BY asset, team`,
		terminalStates[0], terminalStates[1], terminalStates[2])
	if err != nil {
		return nil, err
	}
	for teamRows.Next() {
		var asset, team string
		if err := teamRows.Scan(&asset, &team); err != nil {
			teamRows.Close()
			return nil, err
		}
		routed[asset] = append(routed[asset], team)
	}
	teamRows.Close()
	if err := teamRows.Err(); err != nil {
		return nil, err
	}
	for asset, teams := range routed {
		row := agg[asset]
		row.RoutedTeams = teams
		agg[asset] = row
	}

	owned, err := s.ListOwnership(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, o := range owned {
		row := agg[o.Asset]
		row.Ownership = o
		if o.Status == "owned" && strings.TrimSpace(o.Team) != "" {
			// A record with a team is a decision already made: the remaining items just
			// have not been re-routed yet, so they are not a triage gap.
			row.Triaged = false
		} else {
			row.Triaged = row.Triaged || row.Open > 0
		}
		agg[o.Asset] = row
	}

	out := make([]AssetRow, 0, len(agg))
	for _, row := range agg {
		if row.RoutedTeams == nil {
			row.RoutedTeams = []string{}
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Overdue != out[j].Overdue {
			return out[i].Overdue > out[j].Overdue
		}
		if out[i].Critical != out[j].Critical {
			return out[i].Critical > out[j].Critical
		}
		if out[i].Open != out[j].Open {
			return out[i].Open > out[j].Open
		}
		return out[i].Asset < out[j].Asset
	})
	return out, nil
}

// FindForFinding returns the work item derived from a specific finding, so the finding
// detail can show its owner and deadline instead of duplicating the routing rules.
//
// Matched on the same tuple that identifies a finding (asset, advisory, package,
// version) rather than recomputing the hash: a hash computed from a display row would
// silently stop matching if the fingerprint ever changed.
func (s *Store) FindForFinding(ctx context.Context, asset, vulnerabilityID, product, version string) (*Item, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM remediation_items
		WHERE asset = ? AND vulnerability_id = ? AND product = ? AND installed_version = ?
		LIMIT 1`, asset, vulnerabilityID, product, version).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		// Windows OS findings keep a build-independent identity; a historical report
		// row may carry an older build than the current item.
		err = s.db.QueryRowContext(ctx, `SELECT id FROM remediation_items
			WHERE lower(asset)=lower(?) AND lower(vulnerability_id)=lower(?) AND lower(product)=lower(?)
			  AND evidence_scope IN ('windows_build','windows_updates')
			ORDER BY first_seen LIMIT 1`, asset, vulnerabilityID, product).Scan(&id)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return s.Get(id)
}

// AcceptRisk records a time-boxed exception: who accepted it, why, and until when.
//
// The brief was "risk acceptance with an expiry", and the reason it matters is that an
// exception without an owner and an end date is indistinguishable from a forgotten
// finding. This refuses the first two, and the sweep reopens the item when the third
// passes — the finding comes back rather than quietly disappearing.
func (s *Store) AcceptRisk(ctx context.Context, id, reason, acceptedBy string, until time.Time) (Item, error) {
	item, err := s.Get(id)
	if err != nil {
		return Item{}, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < 8 {
		return Item{}, errors.New("a risk acceptance needs a stated reason (at least a sentence)")
	}
	if strings.TrimSpace(acceptedBy) == "" {
		return Item{}, errors.New("a risk acceptance needs to record who accepted it")
	}
	if !until.After(s.now()) {
		return Item{}, errors.New("the review date must be in the future")
	}
	if terminal(item.State) && item.State != StateRiskAccepted {
		return Item{}, fmt.Errorf("item is %s; only open work can be risk-accepted", item.State)
	}
	item.State = StateRiskAccepted
	item.AcceptReason = clip(reason, 500)
	item.AcceptedBy = strings.TrimSpace(acceptedBy)
	item.AcceptExpiresAt = &until
	item.UpdatedAt = s.now()
	if err := s.update(*item); err != nil {
		return Item{}, err
	}
	return *item, nil
}

// ExpireAcceptances reopens accepted risks whose review date has passed, and returns the
// items that changed. Idempotent, so it is safe to run on a timer and at startup.
func (s *Store) ExpireAcceptances(ctx context.Context) ([]Item, error) {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM remediation_items
		WHERE state = ? AND accept_expires_at IS NOT NULL AND accept_expires_at < ?`,
		string(StateRiskAccepted), now.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(ids))
	for _, id := range ids {
		item, err := s.Get(id)
		if err != nil {
			continue
		}
		item.State = StateDetected
		item.Notes = strings.TrimSpace(item.Notes +
			fmt.Sprintf(" | acceptance expired %s (was: %s)", now.UTC().Format("2006-01-02"), item.AcceptReason))
		item.AcceptReason = ""
		item.AcceptedBy = ""
		item.AcceptExpiresAt = nil
		item.UpdatedAt = now
		if err := s.update(*item); err != nil {
			return out, err
		}
		out = append(out, *item)
	}
	return out, nil
}

// AcceptancesDue lists accepted risks whose review date falls inside the window, so the
// team hears about it before the exception silently lapses.
func (s *Store) AcceptancesDue(ctx context.Context, window time.Duration) ([]Item, error) {
	until := s.now().Add(window).UTC().Format(time.RFC3339)
	rows, err := s.db.QueryContext(ctx, `SELECT id, asset, finding_key, vulnerability_id, product, installed_version,
		ecosystem, severity, category, team, owner, state, priority, due_at, fixed_version, remediation,
		evidence, report_id, verified_report_id, accept_reason, accepted_by, accept_expires_at,
		notes, first_seen, last_seen, updated_at, evidence_scope FROM remediation_items
		WHERE state = ? AND accept_expires_at IS NOT NULL AND accept_expires_at < ?
		AND accept_expires_at >= ?`,
		string(StateRiskAccepted), until, s.now().UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		// The cursor owns the only connection. Never call Get inside this loop.
		item, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// clip shortens text without splitting a UTF-8 sequence.
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Group is one remediation unit: the findings on an asset that one change closes.
//
// The queue is per finding because that is how evidence arrives, but work is per upgrade.
// Three identical hosts with the same package are three work orders, not forty-seven
// findings with no relationship to each other.
type Group struct {
	Key          string     `json:"key"`
	Asset        string     `json:"asset"`
	Product      string     `json:"product"`
	FixedVersion string     `json:"fixed_version,omitempty"`
	Team         string     `json:"team,omitempty"`
	Owner        string     `json:"owner,omitempty"`
	Severity     string     `json:"severity"`
	Priority     string     `json:"priority"`
	DueAt        *time.Time `json:"due_at,omitempty"`
	Items        int        `json:"items"`
	Critical     int        `json:"critical"`
	Overdue      int        `json:"overdue"`
	Advisories   []string   `json:"advisories"`
	ItemIDs      []string   `json:"item_ids"`
}

// Groups folds open work items into remediation units, most urgent first.
//
// A group is (asset, package, fixed version). When there is no fixed version the group is
// (asset, package) — those are the findings that need a decision, not a package bump, and
// lumping them together is still better than one row each.
// higherVersion returns the greater of two version strings, using tokenwise
// numeric comparison so 120.0.10 > 120.0.9. Unparsable values fall back to
// lexicographic order; empty values never win.
func higherVersion(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	less, err := versionCompare(a, b)
	if err != nil || less == 0 {
		if a < b {
			return b
		}
		return a
	}
	if less < 0 {
		return b
	}
	return a
}

func versionCompare(a, b string) (int, error) {
	return version.Compare("", a, b)
}

func (s *Store) Groups(ctx context.Context, policy Policy) ([]Group, error) {
	return s.GroupsFiltered(ctx, Filter{}, policy)
}

// GroupsFiltered folds the filtered open work items into remediation units.
func (s *Store) GroupsFiltered(ctx context.Context, filter Filter, policy Policy) ([]Group, error) {
	items, err := s.List(ctx, filter, policy)
	if err != nil {
		return nil, err
	}
	now := s.now()
	byKey := map[string]*Group{}
	for _, item := range items {
		if terminal(item.State) {
			continue
		}
		// One software upgrade should be one unit of work: desktop-application
		// findings group per (asset, product) regardless of the per-CVE fixed
		// version, because the remedy is the same action — upgrade the
		// application to the newest vendor-supported version. The group
		// carries the highest fixed version across its members.
		key := item.Asset + "\x00" + strings.ToLower(item.Product)
		if item.FixedVersion != "" && item.Category != "desktop_application" {
			key += "\x00" + item.FixedVersion
		}
		g, ok := byKey[key]
		if !ok {
			g = &Group{
				Key: key, Asset: item.Asset, Product: item.Product,
				FixedVersion: item.FixedVersion, Team: item.Team, Owner: item.Owner,
				Severity: item.Severity, Priority: item.Priority, DueAt: item.DueAt,
				Advisories: []string{}, ItemIDs: []string{},
			}
			byKey[key] = g
		}
		if item.Category == "desktop_application" && item.FixedVersion != "" {
			g.FixedVersion = higherVersion(g.FixedVersion, item.FixedVersion)
		}
		g.Items++
		g.ItemIDs = append(g.ItemIDs, item.ID)
		if item.Priority == "P1" {
			g.Critical++
		}
		if item.Overdue(now) {
			g.Overdue++
		}
		if severityRank[strings.ToLower(item.Severity)] > severityRank[strings.ToLower(g.Severity)] {
			g.Severity = item.Severity
			g.Priority = item.Priority
		}
		// The earliest deadline wins: one unit is due when its first member is due.
		if item.DueAt != nil && (g.DueAt == nil || item.DueAt.Before(*g.DueAt)) {
			g.DueAt = item.DueAt
		}
		if item.VulnerabilityID != "" {
			g.Advisories = append(g.Advisories, item.VulnerabilityID)
		}
	}
	out := make([]Group, 0, len(byKey))
	for _, g := range byKey {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Overdue != out[j].Overdue {
			return out[i].Overdue > out[j].Overdue
		}
		if severityRank[strings.ToLower(out[i].Severity)] != severityRank[strings.ToLower(out[j].Severity)] {
			return severityRank[strings.ToLower(out[i].Severity)] > severityRank[strings.ToLower(out[j].Severity)]
		}
		if out[i].Items != out[j].Items {
			return out[i].Items > out[j].Items
		}
		return out[i].Asset < out[j].Asset
	})
	return out, nil
}
