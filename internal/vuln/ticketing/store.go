package ticketing

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

// ErrTicketExists means an issue for this finding and project is already tracked.
var ErrTicketExists = errors.New("a ticket for this finding already exists in that project")

// ErrTicketNotFound is returned for an unknown ticket id.
var ErrTicketNotFound = errors.New("no such ticket")

// Ticket is the link between one finding and one GitLab issue.
//
// GitLab stays the source of truth for the issue's state: this row caches what was last
// read so the dashboard can show it without a request per render, and a stale value is
// always recognisable by LastSyncedAt.
type Ticket struct {
	ID              string `json:"id"`
	FindingKey      string `json:"finding_key"`
	Asset           string `json:"asset"`
	VulnerabilityID string `json:"vulnerability_id"`
	// Provider-neutral identity. The legacy project_id/project_path/issue_iid/
	// issue_url fields remain populated for existing GitLab consumers.
	Provider       string `json:"provider,omitempty"`
	IntegrationID  string `json:"integration_id,omitempty"`
	TargetID       string `json:"target_id,omitempty"`
	ExternalID     string `json:"external_id,omitempty"`
	ExternalNumber int    `json:"external_number,omitempty"`
	ExternalURL    string `json:"external_url,omitempty"`
	ProviderState  string `json:"provider_state,omitempty"`
	SyncError      string `json:"sync_error,omitempty"`
	ProjectID      int    `json:"project_id"`
	ProjectPath    string `json:"project_path,omitempty"`
	IssueIID       int    `json:"issue_iid"`
	IssueURL       string `json:"issue_url"`
	Title          string `json:"title"`
	Labels         string `json:"labels,omitempty"`
	State          string `json:"state"`
	Assignee       string `json:"assignee,omitempty"`
	CreatedBy      string `json:"created_by,omitempty"`
	// RemediationStatus is what the plan said when the issue was filed (verified, review,
	// no_fix, ...). It is a snapshot: the finding may change while the ticket waits.
	RemediationStatus string     `json:"remediation_status,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	LastSyncedAt      *time.Time `json:"last_synced_at,omitempty"`
	// Pending is true while a creation is in flight or ended ambiguously. It is what
	// stops a retry from opening a second issue.
	Pending bool `json:"pending"`
	// Note explains a pending/failed reservation in operator terms.
	Note string `json:"note,omitempty"`
}

// Store owns the gitlab_tickets table. It shares the SQLite file with history and
// remediation, so a finding, its work item and its ticket commit against one writer.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// New creates the table if needed. Additive only: existing databases keep working.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("ticketing: nil database")
	}
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		return nil, err
	}
	s := &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
	if err := s.ensureSchema(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) ensureSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS gitlab_tickets (
			id               TEXT PRIMARY KEY,
			finding_key      TEXT NOT NULL,
			asset            TEXT NOT NULL,
			vulnerability_id TEXT NOT NULL,
			project_id       INTEGER NOT NULL,
			project_path     TEXT,
			issue_iid        INTEGER NOT NULL DEFAULT 0,
			issue_url        TEXT NOT NULL DEFAULT '',
			provider         TEXT NOT NULL DEFAULT 'gitlab',
			integration_id   TEXT NOT NULL DEFAULT 'gitlab',
			target_id        TEXT NOT NULL DEFAULT '',
			external_id      TEXT NOT NULL DEFAULT '',
			external_number  INTEGER NOT NULL DEFAULT 0,
			external_url     TEXT NOT NULL DEFAULT '',
			provider_state   TEXT NOT NULL DEFAULT '',
			sync_error       TEXT NOT NULL DEFAULT '',
			title            TEXT NOT NULL,
			labels           TEXT,
			state            TEXT NOT NULL DEFAULT 'pending',
			assignee         TEXT,
			created_by       TEXT,
			created_at       TEXT NOT NULL,
			last_synced_at   TEXT,
			note             TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gitlab_tickets_finding ON gitlab_tickets(finding_key)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("prepare ticket table: %w", err)
		}
	}
	// Existing installs predate these columns, so they are added after the table exists.
	for _, col := range [][2]string{
		{"remediation_status", "TEXT NOT NULL DEFAULT ''"},
		{"content_digest", "TEXT NOT NULL DEFAULT ''"},
		{"provider", "TEXT NOT NULL DEFAULT 'gitlab'"},
		{"integration_id", "TEXT NOT NULL DEFAULT 'gitlab'"},
		{"target_id", "TEXT NOT NULL DEFAULT ''"},
		{"external_id", "TEXT NOT NULL DEFAULT ''"},
		{"external_number", "INTEGER NOT NULL DEFAULT 0"},
		{"external_url", "TEXT NOT NULL DEFAULT ''"},
		{"provider_state", "TEXT NOT NULL DEFAULT ''"},
		{"sync_error", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := s.ensureColumn("gitlab_tickets", col[0], col[1]); err != nil {
			return err
		}
	}
	// Backfill legacy GitLab rows into the provider-neutral columns without
	// altering their identifiers, URLs, titles, states or audit timestamps.
	for _, q := range []string{
		`UPDATE gitlab_tickets SET provider='gitlab' WHERE provider IS NULL OR provider=''`,
		`UPDATE gitlab_tickets SET integration_id='gitlab' WHERE integration_id IS NULL OR integration_id=''`,
		`UPDATE gitlab_tickets SET target_id=CAST(project_id AS TEXT) WHERE (target_id IS NULL OR target_id='') AND project_id > 0`,
		`UPDATE gitlab_tickets SET external_number=issue_iid WHERE external_number=0 AND issue_iid > 0`,
		`UPDATE gitlab_tickets SET external_url=issue_url WHERE (external_url IS NULL OR external_url='') AND issue_url <> ''`,
		`UPDATE gitlab_tickets SET external_id=CAST(issue_iid AS TEXT) WHERE (external_id IS NULL OR external_id='') AND issue_iid > 0`,
		`UPDATE gitlab_tickets SET provider_state=state WHERE (provider_state IS NULL OR provider_state='') AND state <> ''`,
		`DROP INDEX IF EXISTS idx_gitlab_tickets_unique`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_gitlab_tickets_provider_unique
			ON gitlab_tickets(finding_key, provider, integration_id, target_id)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate ticket table: %w", err)
		}
	}
	return nil
}

// SetClock overrides the clock in tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Reserve claims the (finding, project) slot before calling GitLab.
//
// It returns the existing row when one is already tracked, so the caller can either
// report "already exists" or adopt an issue found by a recovery search. A reserved-but-
// unfinished row is deliberately *not* replaceable: that is the case where a previous
// attempt may have created an issue, and guessing would be how duplicates happen.
func (s *Store) Reserve(ctx context.Context, t Ticket) (Ticket, bool, error) {
	if strings.TrimSpace(t.Provider) == "" {
		t.Provider = ProviderGitLab
	}
	if strings.TrimSpace(t.IntegrationID) == "" {
		t.IntegrationID = t.Provider
	}
	if strings.TrimSpace(t.TargetID) == "" && t.ProjectID > 0 {
		t.TargetID = targetIDForProject(t.ProjectID)
	}
	existing, err := s.getByIdentity(ctx, t.FindingKey, t.Provider, t.IntegrationID, t.TargetID)
	if err != nil && t.TargetID == "" && t.ProjectID > 0 {
		// Legacy callers that have not yet populated target_id still find the
		// row through the backfilled GitLab identity.
		existing, err = s.getByIdentity(ctx, t.FindingKey, t.Provider, t.IntegrationID, targetIDForProject(t.ProjectID))
	}
	if err == nil {
		return existing, false, nil
	}
	if !errors.Is(err, ErrTicketNotFound) {
		return Ticket{}, false, err
	}
	if t.ID == "" {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return Ticket{}, false, err
		}
		t.ID = "TKT-" + hex.EncodeToString(buf[:])
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = s.now()
	}
	t.State = "pending"
	if t.ProviderState == "" {
		t.ProviderState = "pending"
	}
	t.IssueURL = ""
	t.IssueIID = 0
	t.ExternalNumber = 0
	t.ExternalURL = ""
	_, err = s.db.ExecContext(ctx, `INSERT INTO gitlab_tickets
		(id, finding_key, asset, vulnerability_id, project_id, project_path, issue_iid, issue_url,
		 provider, integration_id, target_id, external_id, external_number, external_url, provider_state, sync_error,
		 title, labels, state, assignee, created_by, remediation_status, created_at, note)
		VALUES (?,?,?,?,?,?,0,'',?,?,?,?,0,'',?,'',?,?,'pending',?,?,?,?,?)`,
		t.ID, t.FindingKey, t.Asset, t.VulnerabilityID, t.ProjectID, t.ProjectPath,
		t.Provider, t.IntegrationID, t.TargetID, t.ExternalID, t.ProviderState,
		t.Title, t.Labels, t.Assignee, t.CreatedBy, t.RemediationStatus,
		t.CreatedAt.Format(time.RFC3339), t.Note)
	if err != nil {
		// A concurrent insert of the same identity: return what that one reserved.
		if existing, getErr := s.getByIdentity(ctx, t.FindingKey, t.Provider, t.IntegrationID, t.TargetID); getErr == nil {
			return existing, false, nil
		}
		return Ticket{}, false, err
	}
	return t, true, nil
}

// Complete records the issue GitLab returned.
func (s *Store) Complete(ctx context.Context, id string, issue Issue, projectPath, assignee string) (Ticket, error) {
	now := s.now()
	labels := LabelString(issue.Labels)
	cur, _ := s.Get(ctx, id)
	provider := firstNonEmpty(issue.Provider, cur.Provider, ProviderGitLab)
	providerState := firstNonEmpty(issue.ProviderState, issue.State, "opened")
	state := NormalizeState(issue.State)
	externalID := ""
	if issue.ID > 0 {
		externalID = fmt.Sprint(issue.ID)
	}
	projectID := issue.ProjectID
	if projectID <= 0 {
		projectID = cur.ProjectID
	}
	targetID := firstNonEmpty(issue.TargetID, cur.TargetID)
	if targetID == "" && projectID > 0 {
		targetID = targetIDForProject(projectID)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE gitlab_tickets SET
		issue_iid = ?, issue_url = ?, external_id = CASE WHEN ? <> '' THEN ? ELSE external_id END,
		external_number = ?, external_url = ?, provider = ?, provider_state = ?,
		state = ?, labels = ?, assignee = ?, sync_error = '',
		project_id = CASE WHEN ? > 0 THEN ? ELSE project_id END,
		target_id = CASE WHEN ? <> '' THEN ? ELSE target_id END,
		project_path = CASE WHEN ? <> '' THEN ? ELSE project_path END,
		last_synced_at = ?, note = ''
		WHERE id = ?`,
		issue.IID, issue.WebURL, externalID, externalID, issue.IID, issue.WebURL,
		provider, providerState, state, labels, firstNonEmpty(assignee, issue.AssigneeName()),
		projectID, projectID, targetID, targetID, projectPath, projectPath,
		now.Format(time.RFC3339), id)
	if err != nil {
		return Ticket{}, err
	}
	return s.Get(ctx, id)
}

// MarkUnknown records that a creation attempt ended without a definitive answer (timeout,
// dropped connection, 5xx). The row stays pending so the next attempt searches GitLab
// before creating anything.
func (s *Store) MarkUnknown(ctx context.Context, id, note string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE gitlab_tickets SET note = ?, last_synced_at = ? WHERE id = ?`,
		truncate(note, 300), s.now().Format(time.RFC3339), id)
	return err
}

// Abandon removes a reservation whose creation definitively failed (for example a
// rejected token), so the operator can retry cleanly.
func (s *Store) Abandon(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM gitlab_tickets WHERE id = ? AND issue_iid = 0`, id)
	return err
}

// UpdateState stores what a status refresh read, without touching anything else.
func (s *Store) UpdateState(ctx context.Context, id, state, assignee string) (Ticket, error) {
	return s.UpdateProviderState(ctx, id, NormalizeState(state), state, assignee)
}

// UpdateProviderState records the normalized status plus the provider's raw
// status word and clears the last synchronization error.
func (s *Store) UpdateProviderState(ctx context.Context, id, state, providerState, assignee string) (Ticket, error) {
	now := s.now()
	_, err := s.db.ExecContext(ctx, `UPDATE gitlab_tickets SET state = ?, provider_state = ?,
		assignee = ?, sync_error = '', last_synced_at = ? WHERE id = ?`,
		NormalizeState(state), firstNonEmpty(providerState, state), assignee, now.Format(time.RFC3339), id)
	if err != nil {
		return Ticket{}, err
	}
	return s.Get(ctx, id)
}

// MarkSyncError records a background/status synchronization failure without
// discarding the last known state or link.
func (s *Store) MarkSyncError(ctx context.Context, id, msg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE gitlab_tickets SET sync_error = ? WHERE id = ?`, truncate(msg, 300), id)
	return err
}

// ForFinding returns every ticket tracked for a finding (normally one, but a reading of
// the data should not assume that).
func (s *Store) ForFinding(ctx context.Context, findingKey string) ([]Ticket, error) {
	rows, err := s.db.QueryContext(ctx, ticketColumns+` WHERE finding_key = ? ORDER BY created_at`, findingKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ticket{}
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListByProvider returns tickets for one provider, newest first.
func (s *Store) ListByProvider(ctx context.Context, provider string, limit int) ([]Ticket, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, ticketColumns+` WHERE COALESCE(NULLIF(provider,''),'gitlab') = ? ORDER BY created_at DESC LIMIT ?`, provider, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ticket{}
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ForFindingProvider returns tickets for a finding scoped to one provider.
func (s *Store) ForFindingProvider(ctx context.Context, findingKey, provider string) ([]Ticket, error) {
	rows, err := s.db.QueryContext(ctx, ticketColumns+` WHERE finding_key = ? AND COALESCE(NULLIF(provider,''),'gitlab') = ? ORDER BY created_at`, findingKey, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ticket{}
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// List returns the most recent tickets, newest first.
func (s *Store) List(ctx context.Context, limit int) ([]Ticket, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, ticketColumns+` ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ticket{}
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Get returns one ticket by id.
func (s *Store) Get(ctx context.Context, id string) (Ticket, error) {
	row := s.db.QueryRowContext(ctx, ticketColumns+` WHERE id = ?`, id)
	t, err := scanTicket(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Ticket{}, ErrTicketNotFound
		}
		return Ticket{}, err
	}
	return t, nil
}

func (s *Store) getByIdentity(ctx context.Context, findingKey, provider, integrationID, targetID string) (Ticket, error) {
	row := s.db.QueryRowContext(ctx, ticketColumns+` WHERE finding_key = ? AND COALESCE(NULLIF(provider,''),'gitlab') = ? AND COALESCE(NULLIF(integration_id,''),'gitlab') = ? AND target_id = ?`,
		findingKey, provider, integrationID, targetID)
	t, err := scanTicket(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Ticket{}, ErrTicketNotFound
		}
		return Ticket{}, err
	}
	return t, nil
}

const ticketColumns = `SELECT id, finding_key, asset, vulnerability_id, project_id,
	COALESCE(project_path,''), issue_iid, issue_url,
	COALESCE(provider,''), COALESCE(integration_id,''), COALESCE(target_id,''),
	COALESCE(external_id,''), external_number, COALESCE(external_url,''),
	COALESCE(provider_state,''), COALESCE(sync_error,''),
	title, COALESCE(labels,''), state,
	COALESCE(assignee,''), COALESCE(created_by,''), COALESCE(remediation_status,''),
	created_at, COALESCE(last_synced_at,''), COALESCE(note,'') FROM gitlab_tickets`

type scanner interface {
	Scan(dest ...any) error
}

func scanTicket(sc scanner) (Ticket, error) {
	var (
		t       Ticket
		created string
		synced  string
		iid     int
		project int
	)
	if err := sc.Scan(&t.ID, &t.FindingKey, &t.Asset, &t.VulnerabilityID, &project, &t.ProjectPath,
		&iid, &t.IssueURL, &t.Provider, &t.IntegrationID, &t.TargetID, &t.ExternalID,
		&t.ExternalNumber, &t.ExternalURL, &t.ProviderState, &t.SyncError,
		&t.Title, &t.Labels, &t.State, &t.Assignee, &t.CreatedBy,
		&t.RemediationStatus, &created, &synced, &t.Note); err != nil {
		return Ticket{}, err
	}
	t.ProjectID = project
	t.IssueIID = iid
	t.CreatedAt, _ = time.Parse(time.RFC3339, created)
	if synced != "" {
		if ts, err := time.Parse(time.RFC3339, synced); err == nil {
			t.LastSyncedAt = &ts
		}
	}
	if t.Provider == "" {
		t.Provider = ProviderGitLab
	}
	if t.IntegrationID == "" {
		t.IntegrationID = t.Provider
	}
	if t.TargetID == "" && project > 0 {
		t.TargetID = targetIDForProject(project)
	}
	if t.ExternalNumber == 0 {
		t.ExternalNumber = iid
	}
	if t.ExternalURL == "" {
		t.ExternalURL = t.IssueURL
	}
	if t.ProviderState == "" {
		t.ProviderState = t.State
	}
	t.Pending = t.ExternalNumber == 0 && t.IssueIID == 0
	return t, nil
}

func stateOrOpened(state string) string {
	if state == "" {
		return "opened"
	}
	return state
}

// ensureColumn adds a column to an existing table when the catalogue says it is missing.
func (s *Store) ensureColumn(table, column, ddl string) error {
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info(?)`, table)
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
	_, err = s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, ddl))
	return err
}

// SetContentDigest records what the issue body said, so a later assessment can tell whether the
// ticket needs updating (new CVEs closed by the same action) or is already current.
func (s *Store) SetContentDigest(ctx context.Context, id, digest string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE gitlab_tickets SET content_digest = ? WHERE id = ?`, digest, id)
	return err
}

// ContentDigest returns the stored digest for a ticket ("" when never recorded).
func (s *Store) ContentDigest(ctx context.Context, id string) (string, error) {
	var d string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(content_digest,'') FROM gitlab_tickets WHERE id = ?`, id).Scan(&d)
	return d, err
}
