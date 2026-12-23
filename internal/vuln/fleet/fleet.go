// Package fleet stores enrolled Clanker Guard endpoint agents, their per-agent
// credentials, and the activity they report.
//
// Enrollment is the only trust bootstrap: the operator copies one shared
// enrollment token out of the dashboard, an agent exchanges it for a per-agent
// bearer token, and every later call is authenticated with that token. Tokens are
// stored as SHA-256 hashes, so a copy of the database authenticates nothing, and
// revoking one endpoint leaves the rest of the fleet working.
//
// Nothing here accepts a report on trust: the API layer validates the document
// and the store only records what it was given.
package fleet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

// States an endpoint can report. Anything else is refused rather than stored, so
// the dashboard can never render an invented status.
const (
	StateEnrolled  = "enrolled"
	StateIdle      = "idle"
	StateScanning  = "scanning"
	StateReporting = "reporting"
	StateError     = "error"
)

// ValidStates is the closed set the API accepts in a check-in.
var ValidStates = map[string]bool{
	StateEnrolled:  true,
	StateIdle:      true,
	StateScanning:  true,
	StateReporting: true,
	StateError:     true,
}

// ReachableWindow is how long after its last check-in an endpoint is still
// treated as reachable when no claim request is held.
//
// "Offline" must mean unreachable. An agent that is watching re-opens its claim
// request within a second, so this window only covers the gap between finishing a
// report and reconnecting. An endpoint that finished an install-time scan and has
// no watcher running is genuinely unreachable, and after this window it is shown
// as offline instead of pretending otherwise.
const ReachableWindow = 60 * time.Second

var (
	// ErrNotFound means no such agent (or the token is for one that was revoked).
	ErrNotFound = errors.New("agent not found")
	// ErrRevoked distinguishes a deliberately revoked endpoint from an unknown one.
	ErrRevoked = errors.New("agent is revoked")
	// ErrIdentityConflict means a hostname is already enrolled and the caller did
	// not prove it holds that agent's credential.
	ErrIdentityConflict = errors.New("hostname is already enrolled by another agent")
)

// Agent is one enrolled endpoint.
type Agent struct {
	ID         string     `json:"id"`
	Host       string     `json:"host"`
	OS         string     `json:"os,omitempty"`
	Version    string     `json:"version,omitempty"`
	State      string     `json:"state"`
	Phase      string     `json:"phase,omitempty"`
	Percent    int        `json:"percent"`
	Message    string     `json:"message,omitempty"`
	Findings   int        `json:"findings"`
	LastReport string     `json:"last_report_id,omitempty"`
	EnrolledAt time.Time  `json:"enrolled_at"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	Revoked    bool       `json:"revoked"`
	// LastSequence is the highest submission sequence accepted from this agent. It
	// makes replayed reports detectable without trusting a client-supplied id.
	LastSequence int64 `json:"last_sequence"`

	// hash is the stored credential hash, used only to verify proof of possession
	// during re-enrollment. It is never serialised.
	hash string
}

// Online reports whether the dashboard should treat the endpoint as reachable.
func (a Agent) Online(now time.Time) bool {
	if a.Revoked || a.LastSeen == nil {
		return false
	}
	return now.Sub(*a.LastSeen) < ReachableWindow
}

// Event is one recorded activity update, so "what is it doing" has a short
// history instead of a single mutable row.
type Event struct {
	At      time.Time `json:"at"`
	State   string    `json:"state"`
	Phase   string    `json:"phase,omitempty"`
	Percent int       `json:"percent"`
	Message string    `json:"message,omitempty"`
}

// Checkin is what an agent reports about itself.
type Checkin struct {
	TaskID    string
	Attempt   int
	Heartbeat bool
	State     string
	Phase     string
	Percent   int
	Message   string
	Findings  int
	Version   string
	OS        string
}

const schema = `
CREATE TABLE IF NOT EXISTS agents (
  id             TEXT PRIMARY KEY,
  host           TEXT NOT NULL,
  os             TEXT NOT NULL DEFAULT '',
  version        TEXT NOT NULL DEFAULT '',
  token_hash     TEXT NOT NULL,
  state          TEXT NOT NULL DEFAULT 'enrolled',
  phase          TEXT NOT NULL DEFAULT '',
  percent        INTEGER NOT NULL DEFAULT 0,
  message        TEXT NOT NULL DEFAULT '',
  findings       INTEGER NOT NULL DEFAULT 0,
  last_report_id TEXT NOT NULL DEFAULT '',
  enrolled_at    TEXT NOT NULL,
  last_seen      TEXT,
  revoked        INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_token ON agents(token_hash);
CREATE TABLE IF NOT EXISTS agent_events (
  seq      INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  at       TEXT NOT NULL,
  state    TEXT NOT NULL,
  phase    TEXT NOT NULL DEFAULT '',
  percent  INTEGER NOT NULL DEFAULT 0,
  message  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_events_agent ON agent_events(agent_id, seq DESC);
CREATE TABLE IF NOT EXISTS removed_assets (
  host       TEXT PRIMARY KEY,
  removed_at TEXT NOT NULL DEFAULT ''
);
-- Backfill: hosts whose only enrollment was revoked disappear from the
-- assets list; a host with a live agent is never considered removed.
INSERT OR IGNORE INTO removed_assets (host, removed_at)
  SELECT lower(host), '' FROM agents WHERE revoked = 1
    AND lower(host) NOT IN (SELECT lower(host) FROM agents WHERE revoked = 0);
CREATE TABLE IF NOT EXISTS agent_enroll_tokens (
  token_hash TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at    TEXT,
  used_by    TEXT NOT NULL DEFAULT '',
  label      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_enroll_expiry ON agent_enroll_tokens(expires_at);
`

// enrollTokenKey is the settings row holding the shared bootstrap secret.
const enrollTokenKey = "agents.enroll_token"

// Store owns the fleet tables inside the shared cache database.
type Store struct {
	db  *sql.DB
	now func() time.Time
	// mu serialises enrollment so a check-then-insert race cannot create two
	// active agents for the same hostname within one process. The partial unique
	// index below is the database-level backstop across processes.
	mu sync.Mutex
}

type sqlQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// New prepares the fleet tables. db is the cache database the API already opened.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("fleet: nil database")
	}
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initialise fleet tables: %w", err)
	}
	if _, err := db.Exec(taskSchema); err != nil {
		return nil, fmt.Errorf("initialise agent task table: %w", err)
	}
	// Ensure columns added after the first release exist on older databases. This
	// must happen before any index references them.
	for _, stmt := range []string{
		`ALTER TABLE agents ADD COLUMN last_sequence INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_tasks ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_tasks ADD COLUMN lease_expires_at TEXT`,
	} {
		if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return nil, fmt.Errorf("migrate fleet schema: %w", err)
		}
	}
	if _, err := db.Exec(taskIndexes); err != nil {
		return nil, fmt.Errorf("initialise agent task indexes: %w", err)
	}
	if err := migrateActiveHostUniqueness(db); err != nil {
		return nil, err
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

// migrateActiveHostUniqueness resolves legacy duplicate active enrollments for
// the same hostname (case-insensitive) without deleting data. The newest
// enrollment stays active; older duplicates are revoked and stay queryable for
// history. A partial unique index then makes a second active agent impossible.
func migrateActiveHostUniqueness(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("migrate fleet host uniqueness: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT lower(host) FROM agents WHERE revoked = 0
		GROUP BY lower(host) HAVING COUNT(*) > 1`)
	if err != nil {
		return fmt.Errorf("inspect duplicate active hosts: %w", err)
	}
	var duplicates []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		duplicates = append(duplicates, h)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	for _, host := range duplicates {
		idRows, err := tx.Query(`SELECT id FROM agents WHERE revoked = 0 AND lower(host) = ?
			ORDER BY enrolled_at DESC, id DESC`, host)
		if err != nil {
			return err
		}
		var ids []string
		for idRows.Next() {
			var id string
			if err := idRows.Scan(&id); err != nil {
				idRows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := idRows.Err(); err != nil {
			idRows.Close()
			return err
		}
		idRows.Close()
		for _, id := range ids[1:] {
			if _, err := tx.Exec(`UPDATE agents SET revoked = 1, state = ?, message = ?
				WHERE id = ?`, StateError, "duplicate hostname quarantined during migration", id); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
				VALUES (?,?,?,?,?,?)`, id, now, StateError, "", 0,
				"duplicate hostname quarantined during migration"); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_active_host
		ON agents(lower(host)) WHERE revoked = 0`); err != nil {
		return fmt.Errorf("create active host uniqueness index: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit fleet host uniqueness migration: %w", err)
	}
	return nil
}

// SetClock is for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// DefaultEnrollTokenTTL bounds how long a freshly minted enrollment token is
// usable. Short enough that a leaked token is not a standing invitation.
const DefaultEnrollTokenTTL = 24 * time.Hour

var (
	// ErrEnrollTokenInvalid means no such token (unknown, or already purged).
	ErrEnrollTokenInvalid = errors.New("enrollment token is not valid")
	// ErrEnrollTokenExpired means the token aged out before it was used.
	ErrEnrollTokenExpired = errors.New("enrollment token has expired")
	// ErrEnrollTokenUsed means the token was already exchanged. Tokens are
	// single-use so one leaked installer command cannot enroll a second endpoint.
	ErrEnrollTokenUsed = errors.New("enrollment token has already been used")
)

// MintEnrollToken creates a single-use enrollment token.
//
// The token is returned in plaintext exactly once; only its SHA-256 is stored, so
// a database copy does not yield usable tokens.
func (s *Store) MintEnrollToken(ctx context.Context, ttl time.Duration, label string) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultEnrollTokenTTL
	}
	token, err := randomToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	expires := now.Add(ttl)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO agent_enroll_tokens
		(token_hash, created_at, expires_at, label) VALUES (?,?,?,?)`,
		hashToken(token), now.Format(time.RFC3339), expires.Format(time.RFC3339), truncate(label, 100)); err != nil {
		return "", time.Time{}, err
	}
	// Opportunistic cleanup: expired and long-used tokens are useless.
	_, _ = s.db.ExecContext(ctx, `DELETE FROM agent_enroll_tokens
		WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)`,
		now.Add(-time.Hour).Format(time.RFC3339), now.Add(-7*24*time.Hour).Format(time.RFC3339))
	return token, expires, nil
}

// ConsumeEnrollToken validates a token and burns it atomically. The UPDATE is
// conditional, so two simultaneous enrollments cannot both use one token.
func (s *Store) ConsumeEnrollToken(ctx context.Context, token, usedBy string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return ErrEnrollTokenInvalid
	}
	now := s.now()
	hash := hashToken(token)
	res, err := s.db.ExecContext(ctx, `UPDATE agent_enroll_tokens SET used_at = ?, used_by = ?
		WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		now.Format(time.RFC3339), truncate(usedBy, 120), hash, now.Format(time.RFC3339))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	// Explain the failure precisely enough to act on, without disclosing whether
	// an unknown hash ever existed beyond "not valid".
	var usedAt, expiresAt sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT used_at, expires_at FROM agent_enroll_tokens WHERE token_hash = ?`, hash).
		Scan(&usedAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrEnrollTokenInvalid
	}
	if err != nil {
		return err
	}
	if usedAt.Valid && usedAt.String != "" {
		return ErrEnrollTokenUsed
	}
	if expiresAt.Valid {
		if ts, perr := time.Parse(time.RFC3339, expiresAt.String); perr == nil && !now.Before(ts) {
			return ErrEnrollTokenExpired
		}
	}
	return ErrEnrollTokenInvalid
}

// Enroll registers a new endpoint, or re-attaches an existing one when the caller
// proves it already holds that agent's credential.
//
// A hostname is not an identity. Re-enrolling a hostname that is already active
// must NOT rotate the existing agent's credential: otherwise any machine that
// claims the name (DHCP reuse, a clone, an attacker on the segment) would take
// over the endpoint's identity and its findings history. Re-attaching therefore
// requires the current token; an operator who has lost it revokes the agent first
// (POST /api/agents/{id}/revoke), after which enrollment starts a fresh identity.
func (s *Store) Enroll(ctx context.Context, host, osName, version, proofOfPossession string) (Agent, string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return Agent{}, "", errors.New("host is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	host = truncate(host, 255)
	osName = truncate(osName, 120)
	version = truncate(version, 64)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Agent{}, "", err
	}
	defer tx.Rollback()
	existing, err := s.agentByHostQ(ctx, tx, host)
	if err != nil {
		return Agent{}, "", err
	}
	if existing != nil {
		if strings.TrimSpace(proofOfPossession) == "" {
			return Agent{}, "", ErrIdentityConflict
		}
		// The proof is checked against the agent that owns this hostname, and only
		// that agent: a token for a different endpoint proves nothing here.
		if subtle.ConstantTimeCompare([]byte(hashToken(proofOfPossession)), []byte(existing.hash)) != 1 {
			return Agent{}, "", ErrIdentityConflict
		}
		token, err := randomToken()
		if err != nil {
			return Agent{}, "", err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE agents SET
			token_hash = ?, os = CASE WHEN ? <> '' THEN ? ELSE os END,
			version = CASE WHEN ? <> '' THEN ? ELSE version END,
			state = ?, phase = '', percent = 0, message = ?, last_seen = ?
			WHERE id = ?`,
			hashToken(token), osName, osName, version, version, StateEnrolled,
			"re-enrolled with proof of possession; token rotated",
			now.Format(time.RFC3339), existing.ID); err != nil {
			return Agent{}, "", err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
			VALUES (?,?,?,?,?,?)`, existing.ID, now.Format(time.RFC3339), StateEnrolled, "", 0,
			"re-enrolled with proof of possession"); err != nil {
			return Agent{}, "", err
		}
		if err := tx.Commit(); err != nil {
			return Agent{}, "", err
		}
		a, err := s.Get(ctx, existing.ID)
		if err != nil {
			return Agent{}, "", err
		}
		return a, token, nil
	}

	token, err := randomToken()
	if err != nil {
		return Agent{}, "", err
	}
	id, err := agentID()
	if err != nil {
		return Agent{}, "", err
	}
	a := Agent{
		ID:         id,
		Host:       host,
		OS:         osName,
		Version:    version,
		State:      StateEnrolled,
		EnrolledAt: now,
		Message:    "enrolled; no check-in yet",
	}
	lastSeen := now
	a.LastSeen = &lastSeen
	if _, err := tx.ExecContext(ctx, `INSERT INTO agents
		(id, host, os, version, token_hash, state, phase, percent, message, findings, last_report_id, enrolled_at, last_seen, revoked)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)`,
		a.ID, a.Host, a.OS, a.Version, hashToken(token), a.State, "", 0, a.Message, 0, "",
		now.Format(time.RFC3339), now.Format(time.RFC3339)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return Agent{}, "", ErrIdentityConflict
		}
		return Agent{}, "", err
	}
	// A fresh enrollment brings the host back into the assets list.
	if _, err := tx.ExecContext(ctx, `DELETE FROM removed_assets WHERE host = ?`, strings.ToLower(a.Host)); err != nil {
		return Agent{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Agent{}, "", err
	}
	return a, token, nil
}

// agentByHost returns the newest non-revoked record for a hostname, if any.
// Hostname comparison is case-insensitive.
func (s *Store) agentByHost(ctx context.Context, host string) (*Agent, error) {
	return s.agentByHostQ(ctx, s.db, host)
}

func (s *Store) agentByHostQ(ctx context.Context, q sqlQuerier, host string) (*Agent, error) {
	var (
		a        Agent
		enrolled string
		lastSeen sql.NullString
		revoked  int
	)
	err := q.QueryRowContext(ctx, `SELECT id, host, os, version, state, phase, percent, message,
		findings, last_report_id, enrolled_at, last_seen, revoked, token_hash FROM agents
		WHERE lower(host) = lower(?) AND revoked = 0 ORDER BY enrolled_at DESC, id DESC LIMIT 1`, strings.TrimSpace(host)).
		Scan(&a.ID, &a.Host, &a.OS, &a.Version, &a.State, &a.Phase, &a.Percent, &a.Message,
			&a.Findings, &a.LastReport, &enrolled, &lastSeen, &revoked, &a.hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.EnrolledAt, _ = time.Parse(time.RFC3339, enrolled)
	if lastSeen.Valid && lastSeen.String != "" {
		if ts, perr := time.Parse(time.RFC3339, lastSeen.String); perr == nil {
			a.LastSeen = &ts
		}
	}
	a.Revoked = revoked != 0
	return &a, nil
}

// HostEnrolled reports whether a non-revoked agent already owns this hostname.
//
// The enrollment handler uses it to tell two very different requests apart: an endpoint
// re-attaching an identity it already holds (its credential is the proof), and a caller asking
// for a brand-new identity (which still needs an enrollment token). Without the distinction a
// presented-but-unverified credential would fall through to the create path and mint an agent.
func (s *Store) HostEnrolled(ctx context.Context, host string) (bool, error) {
	a, err := s.agentByHost(ctx, host)
	if err != nil {
		return false, err
	}
	return a != nil, nil
}

// Authenticate resolves a bearer token to its agent.
func (s *Store) Authenticate(ctx context.Context, token string) (Agent, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Agent{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT id, host, os, version, state, phase, percent, message,
		findings, last_report_id, enrolled_at, last_seen, revoked, last_sequence FROM agents WHERE token_hash = ?`,
		hashToken(token))
	var (
		a        Agent
		enrolled string
		lastSeen sql.NullString
		revoked  int
	)
	if err := row.Scan(&a.ID, &a.Host, &a.OS, &a.Version, &a.State, &a.Phase, &a.Percent, &a.Message,
		&a.Findings, &a.LastReport, &enrolled, &lastSeen, &revoked, &a.LastSequence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Agent{}, ErrNotFound
		}
		return Agent{}, err
	}
	a.EnrolledAt, _ = time.Parse(time.RFC3339, enrolled)
	if lastSeen.Valid && lastSeen.String != "" {
		if ts, perr := time.Parse(time.RFC3339, lastSeen.String); perr == nil {
			a.LastSeen = &ts
		}
	}
	a.Revoked = revoked != 0
	if a.Revoked {
		return Agent{}, ErrRevoked
	}
	return a, nil
}

// Checkin records what an agent is doing right now and appends it to its history.
func (s *Store) Checkin(ctx context.Context, agentID string, ci Checkin) error {
	if !ValidStates[ci.State] {
		return fmt.Errorf("unknown agent state %q", ci.State)
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if ci.TaskID != "" {
		res, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET lease_expires_at = ?
			WHERE id = ? AND agent_id = ? AND status = ? AND attempts = ? AND lease_expires_at >= ?`,
			now.Add(TaskLease).Format(time.RFC3339), ci.TaskID, agentID, TaskRunning, ci.Attempt, now.Format(time.RFC3339))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrStaleAttempt
		}
	}
	if ci.Heartbeat {
		if ci.TaskID == "" {
			return ErrStaleAttempt
		}
		if _, err := tx.ExecContext(ctx, "UPDATE agents SET last_seen = ? WHERE id = ? AND revoked = 0", now.Format(time.RFC3339), agentID); err != nil {
			return err
		}
		return tx.Commit()
	}
	// Check-ins describe work in progress. Only report ingestion owns the count.
	res, err := tx.ExecContext(ctx, `UPDATE agents SET
		state = ?, phase = ?, percent = ?, message = ?,
		version = CASE WHEN ? <> '' THEN ? ELSE version END,
		os = CASE WHEN ? <> '' THEN ? ELSE os END,
		last_seen = ? WHERE id = ? AND revoked = 0`,
		ci.State, truncate(ci.Phase, 64), clampPercent(ci.Percent), truncate(ci.Message, 500),
		truncate(ci.Version, 64), truncate(ci.Version, 64),
		truncate(ci.OS, 120), truncate(ci.OS, 120), now.Format(time.RFC3339), agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`,
		agentID, now.Format(time.RFC3339), ci.State, truncate(ci.Phase, 64), clampPercent(ci.Percent),
		truncate(ci.Message, 500)); err != nil {
		return err
	}
	// Keep a short trailing history per agent instead of an unbounded table.
	_, err = tx.ExecContext(ctx, `DELETE FROM agent_events WHERE agent_id = ? AND seq NOT IN (
		SELECT seq FROM agent_events WHERE agent_id = ? ORDER BY seq DESC LIMIT 100)`, agentID, agentID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Touch records contact without changing what the agent is doing.
//
// last_seen means "when did we last hear from this endpoint". A held claim request is
// hearing from it, so it counts: without this, an agent that is reliably watching for
// work showed as "online, last seen 2h ago" — the reachability signal and the clock
// disagreed, which reads as a broken dashboard.
func (s *Store) Touch(ctx context.Context, agentID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE agents SET last_seen = ? WHERE id = ? AND revoked = 0`,
		s.now().Format(time.RFC3339), agentID)
	return err
}

// MarkReport records the run id and finding count of an ingested report.
func (s *Store) MarkReport(ctx context.Context, agentID, runID string, findings int) error {
	now := s.now()
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET state = ?, phase = 'idle', percent = 100,
		message = ?, findings = ?, last_report_id = ?, last_seen = ? WHERE id = ? AND revoked = 0`,
		StateIdle, fmt.Sprintf("reported %d findings", findings), findings,
		truncate(runID, 120), now.Format(time.RFC3339), agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`, agentID, now.Format(time.RFC3339), StateIdle, "idle", 100,
		fmt.Sprintf("reported %d findings", findings))
	return err
}

// ReleaseEnrollToken un-burns a token after an enrollment that failed for a reason
// other than the token itself (an identity conflict, a rejected hostname). Without
// this a mistyped hostname would cost the operator a single-use token. Release is
// limited to tokens used in the last few minutes so it cannot be abused to revive
// an old one.
func (s *Store) ReleaseEnrollToken(ctx context.Context, token, usedBy string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return ErrEnrollTokenInvalid
	}
	now := s.now()
	res, err := s.db.ExecContext(ctx, `UPDATE agent_enroll_tokens SET used_at = NULL, used_by = ''
		WHERE token_hash = ? AND used_by = ? AND used_at IS NOT NULL AND used_at > ?`,
		hashToken(token), truncate(usedBy, 120), now.Add(-5*time.Minute).Format(time.RFC3339))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrEnrollTokenInvalid
	}
	return nil
}

// List returns every enrolled agent, newest activity first.
func (s *Store) List(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host, os, version, state, phase, percent, message,
		findings, last_report_id, enrolled_at, last_seen, revoked FROM agents
		ORDER BY COALESCE(last_seen, enrolled_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get returns one agent by id.
func (s *Store) Get(ctx context.Context, id string) (Agent, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, host, os, version, state, phase, percent, message,
		findings, last_report_id, enrolled_at, last_seen, revoked FROM agents WHERE id = ?`, id)
	return scanAgent(row)
}

// ErrNotRevoked means the endpoint is still active and must be revoked first.
var ErrNotRevoked = errors.New("agent is not revoked")

// Revoke disables an endpoint's token. The record is kept so its last report and
// history remain attributable, and its host leaves the assets list until a new
// enrollment brings it back.
func (s *Store) Revoke(ctx context.Context, id string) error {
	ag, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET revoked = 1, state = ?, message = ? WHERE id = ?`,
		StateError, "revoked by operator", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return s.MarkAssetRemoved(ctx, ag.Host)
}

// MarkAssetRemoved hides a host from the assets list. Enrollment clears it.
func (s *Store) MarkAssetRemoved(ctx context.Context, host string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO removed_assets (host, removed_at)
		VALUES (?, ?)`, strings.ToLower(host), s.now().Format(time.RFC3339))
	return err
}

// UnmarkAssetRemoved brings a host back into the assets list (re-enrollment).
func (s *Store) UnmarkAssetRemoved(ctx context.Context, host string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM removed_assets WHERE host = ?`, strings.ToLower(host))
	return err
}

// RemovedHosts returns the lowercased hosts hidden from the assets list.
func (s *Store) RemovedHosts(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host FROM removed_assets`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out[h] = true
	}
	return out, rows.Err()
}

// Delete removes a revoked agent and its event history. Active endpoints are
// refused: deleting a live agent would orphan an enrolled endpoint whose
// token still works. Reports and findings are keyed by host and stay
// attributable after the enrollment row is gone.
func (s *Store) Delete(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var revoked int
	if err := tx.QueryRowContext(ctx, `SELECT revoked FROM agents WHERE id = ?`, id).Scan(&revoked); err != nil {
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		return err
	}
	if revoked == 0 {
		return ErrNotRevoked
	}
	var host string
	if err := tx.QueryRowContext(ctx, `SELECT host FROM agents WHERE id = ?`, id).Scan(&host); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_events WHERE agent_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO removed_assets (host, removed_at)
		VALUES (?, ?)`, strings.ToLower(host), s.now().Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}

// Events returns the most recent activity for one agent.
func (s *Store) Events(ctx context.Context, agentID string, limit int) ([]Event, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, state, phase, percent, message FROM agent_events
		WHERE agent_id = ? ORDER BY seq DESC LIMIT ?`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var at, state, phase, message string
		var percent int
		if err := rows.Scan(&at, &state, &phase, &percent, &message); err != nil {
			return nil, err
		}
		ts, _ := time.Parse(time.RFC3339, at)
		out = append(out, Event{At: ts, State: state, Phase: phase, Percent: percent, Message: message})
	}
	return out, rows.Err()
}

// --- helpers ---

// rowScanner covers *sql.Row and *sql.Rows.
type rowScanner interface{ Scan(dest ...any) error }

func scanAgent(r rowScanner) (Agent, error) {
	var (
		a        Agent
		enrolled string
		lastSeen sql.NullString
		revoked  int
	)
	if err := r.Scan(&a.ID, &a.Host, &a.OS, &a.Version, &a.State, &a.Phase, &a.Percent, &a.Message,
		&a.Findings, &a.LastReport, &enrolled, &lastSeen, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Agent{}, ErrNotFound
		}
		return Agent{}, err
	}
	a.EnrolledAt, _ = time.Parse(time.RFC3339, enrolled)
	if lastSeen.Valid && lastSeen.String != "" {
		if ts, err := time.Parse(time.RFC3339, lastSeen.String); err == nil {
			a.LastSeen = &ts
		}
	}
	a.Revoked = revoked != 0
	return a, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func agentID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate agent id: %w", err)
	}
	return "AGT-" + hex.EncodeToString(b), nil
}

// hashToken is what gets stored: a stolen database row cannot be replayed.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	// Cut on a rune boundary so a multi-byte hostname or message stays valid UTF-8.
	for i := max; i > 0; i-- {
		if utf8ValidPrefix(s[:i]) {
			return s[:i]
		}
	}
	return s[:max]
}

func utf8ValidPrefix(b string) bool {
	for _, r := range b {
		if r == '\uFFFD' {
			return false
		}
	}
	return true
}

func clampPercent(p int) int {
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

// ---------------------------------------------------------------- tasks ---

// Task states. A task is the only way the server can ask an endpoint to do
// something, and it is still pull-based: the agent claims the work when it next
// checks in. The server never connects to an endpoint.
const (
	TaskQueued  = "queued"
	TaskRunning = "running"
	TaskDone    = "done"
	TaskFailed  = "failed"
	// TaskScan is the only kind today; a scan of the enrolled host.
	TaskScan = "scan"
)

// Task is one unit of work queued for an endpoint.
type Task struct {
	ID          string     `json:"id"`
	AgentID     string     `json:"agent_id"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	RequestedAt time.Time  `json:"requested_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Note        string     `json:"note,omitempty"`
	ReportID    string     `json:"report_id,omitempty"`
	// Attempts counts claims, so a crash-looping agent is visible and bounded.
	Attempts int `json:"attempts"`
	// LeaseExpiresAt is when the server stops trusting a running claim.
	LeaseExpiresAt *time.Time `json:"lease_expires_at,omitempty"`
}

const taskSchema = `
CREATE TABLE IF NOT EXISTS agent_tasks (
  id           TEXT PRIMARY KEY,
  agent_id     TEXT NOT NULL,
  kind         TEXT NOT NULL,
  status       TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  started_at   TEXT,
  finished_at  TEXT,
  note         TEXT NOT NULL DEFAULT '',
  report_id    TEXT NOT NULL DEFAULT '',
  attempts     INTEGER NOT NULL DEFAULT 0,
  lease_expires_at TEXT
);
`

// taskIndexes are created after the column migrations: an index on a column that
// an older database has not got yet would fail the whole startup.
const taskIndexes = `
CREATE INDEX IF NOT EXISTS idx_agent_tasks_agent ON agent_tasks(agent_id, requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_status ON agent_tasks(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_lease ON agent_tasks(status, lease_expires_at);
`

// QueueScanResult is one endpoint's outcome from a batch scan request.
type QueueScanResult struct {
	AgentID string
	Task    Task
	Created bool
	Err     error
}

// QueueScans queues work for several endpoints while preserving the same
// one-pending-task-per-endpoint rule as QueueScan. Expired leases are reaped
// once instead of once per endpoint so a large batch stays bounded.
func (s *Store) QueueScans(ctx context.Context, agentIDs []string) []QueueScanResult {
	s.reapExpiredLeases(ctx)
	out := make([]QueueScanResult, 0, len(agentIDs))
	for _, id := range agentIDs {
		task, created, err := s.queueScan(ctx, id)
		out = append(out, QueueScanResult{AgentID: id, Task: task, Created: created, Err: err})
	}
	return out
}

// QueueScan asks an endpoint for a scan. Re-queueing while one is still pending
// returns the pending task instead of stacking work: a stuck agent must not
// accumulate a queue nobody asked for.
func (s *Store) QueueScan(ctx context.Context, agentID string) (Task, bool, error) {
	s.reapExpiredLeases(ctx)
	return s.queueScan(ctx, agentID)
}

func (s *Store) queueScan(ctx context.Context, agentID string) (Task, bool, error) {
	agent, err := s.Get(ctx, agentID)
	if err != nil {
		return Task{}, false, err
	}
	if agent.Revoked {
		return Task{}, false, ErrRevoked
	}
	if pending, err := s.pendingTask(ctx, agentID); err != nil {
		return Task{}, false, err
	} else if pending != nil {
		return *pending, false, nil
	}
	id, err := taskID()
	if err != nil {
		return Task{}, false, err
	}
	now := s.now()
	t := Task{ID: id, AgentID: agentID, Kind: TaskScan, Status: TaskQueued, RequestedAt: now}
	res, err := s.db.ExecContext(ctx, `INSERT INTO agent_tasks
		(id, agent_id, kind, status, requested_at)
		SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (
			SELECT 1 FROM agent_tasks WHERE agent_id = ? AND status IN (?, ?))`,
		t.ID, t.AgentID, t.Kind, t.Status, now.Format(time.RFC3339), agentID, TaskQueued, TaskRunning)
	if err != nil {
		return Task{}, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		pending, err := s.pendingTask(ctx, agentID)
		if err != nil {
			return Task{}, false, err
		}
		if pending == nil {
			return Task{}, false, ErrNotFound
		}
		return *pending, false, nil
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`, agentID, now.Format(time.RFC3339), StateIdle, "queued", 0,
		"scan requested from the dashboard"); err != nil {
		return Task{}, false, err
	}
	return t, true, nil
}

// ClaimTask hands the oldest queued task to the agent and marks it running.
// Claiming is atomic so two concurrent check-ins cannot both start the same scan.
func (s *Store) ClaimTask(ctx context.Context, agentID string) (*Task, error) {
	s.reapExpiredLeases(ctx)
	pending, err := s.pendingTask(ctx, agentID)
	if err != nil || pending == nil {
		return nil, err
	}
	now := s.now()
	lease := now.Add(TaskLease).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, started_at = ?,
		lease_expires_at = ?, attempts = attempts + 1 WHERE id = ? AND status = ?`,
		TaskRunning, now.Format(time.RFC3339), lease, pending.ID, TaskQueued)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Another claim won the race.
		return nil, nil
	}
	pending.Status = TaskRunning
	pending.StartedAt = &now
	expires := now.Add(TaskLease)
	pending.LeaseExpiresAt = &expires
	pending.Attempts++
	return pending, nil
}

// ErrTaskNotRunning means the task exists but was never claimed (or already
// finished), so the agent cannot report an outcome for it.
var ErrTaskNotRunning = errors.New("task is not running for this agent")

// ErrStaleAttempt means the outcome is for an earlier claim of the same task:
// the lease expired and the work was handed out again.
var ErrStaleAttempt = errors.New("task attempt is stale")

// CompleteTask is the legacy first-claim completion helper.
func (s *Store) CompleteTask(ctx context.Context, agentID, taskID, status, note, reportID string) error {
	return s.CompleteTaskAttempt(ctx, agentID, taskID, 1, status, note, reportID)
}

// CompleteTaskAttempt records the outcome of a claimed task. Only a RUNNING
// claim with a matching, unexpired attempt can finish.
func (s *Store) CompleteTaskAttempt(ctx context.Context, agentID, taskID string, attempt int, status, note, reportID string) error {
	if status != TaskDone && status != TaskFailed {
		return fmt.Errorf("task status must be %q or %q", TaskDone, TaskFailed)
	}
	now := s.now()
	res, err := s.db.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, report_id = ?,
		lease_expires_at = NULL
		WHERE id = ? AND agent_id = ? AND status = ? AND attempts = ? AND lease_expires_at >= ?`,
		status, now.Format(time.RFC3339), truncate(note, 500), truncate(reportID, 120),
		taskID, agentID, TaskRunning, attempt, now.Format(time.RFC3339))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var current string
		var currentAttempts int
		qerr := s.db.QueryRowContext(ctx, `SELECT status, attempts FROM agent_tasks WHERE id = ? AND agent_id = ?`,
			taskID, agentID).Scan(&current, &currentAttempts)
		if errors.Is(qerr, sql.ErrNoRows) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		// A claim that is running now but belongs to another attempt is stale.
		if current == TaskRunning && (currentAttempts != attempt || attempt <= 0) {
			return ErrStaleAttempt
		}
		// A retry after a lost failure acknowledgement must not repeat events.
		if status == TaskFailed && reportID == "" && current == status && currentAttempts == attempt {
			var empty bool
			if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(report_id, '') = '' AND note = ? FROM agent_tasks WHERE id = ? AND agent_id = ?`, truncate(note, 500), taskID, agentID).Scan(&empty); err != nil {
				return err
			}
			if empty {
				return nil
			}
		}
		// Queued means never handed to an agent: the endpoint cannot report it.
		if current == TaskQueued {
			return ErrTaskNotRunning
		}
		// Finished tasks keep their existing contract: not found as running work.
		return ErrNotFound
	}
	msg := "scan finished"
	if status == TaskFailed {
		msg = "scan failed: " + truncate(note, 200)
		if _, err := s.db.ExecContext(ctx, `UPDATE agents SET state = ?, phase = 'failed', message = ?
			WHERE id = ? AND NOT EXISTS (SELECT 1 FROM agent_tasks WHERE agent_id = ? AND status = ?)`,
			StateError, msg, agentID, agentID, TaskRunning); err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`, agentID, now.Format(time.RFC3339), StateIdle, "task", 100, msg)
	return err
}

// Tasks returns the most recent tasks for one endpoint, newest first.
func (s *Store) Tasks(ctx context.Context, agentID string, limit int) ([]Task, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id,
		attempts, lease_expires_at FROM agent_tasks WHERE agent_id = ? ORDER BY requested_at DESC, rowid DESC LIMIT ?`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// LatestTasks returns the newest task for every endpoint that has one. It is
// used by scan-target listings so a page of thousands of assets does not issue
// one query per endpoint.
func (s *Store) LatestTasks(ctx context.Context) (map[string]Task, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id,
		attempts, lease_expires_at FROM (
		SELECT id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id,
			attempts, lease_expires_at,
			ROW_NUMBER() OVER (PARTITION BY agent_id ORDER BY requested_at DESC, rowid DESC) AS rn
		FROM agent_tasks
	) WHERE rn = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out[t.AgentID] = t
	}
	return out, rows.Err()
}

// LatestTask is the newest task for an endpoint, or nil when it never had one.
func (s *Store) LatestTask(ctx context.Context, agentID string) (*Task, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id,
		attempts, lease_expires_at FROM agent_tasks WHERE agent_id = ? ORDER BY requested_at DESC, rowid DESC LIMIT 1`, agentID)
	t, err := scanTask(row)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) pendingTask(ctx context.Context, agentID string) (*Task, error) {
	// Queued work is preferred over a stale running row: a failed requeue or
	// an expired-lease edge must not hide claimable work behind a running task
	// while that row waits for its lease or repair.
	row := s.db.QueryRowContext(ctx, `SELECT id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id,
		attempts, lease_expires_at FROM agent_tasks WHERE agent_id = ? AND status IN (?, ?)
		ORDER BY CASE status WHEN ? THEN 0 ELSE 1 END, requested_at, rowid LIMIT 1`,
		agentID, TaskQueued, TaskRunning, TaskQueued)
	t, err := scanTask(row)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func scanTask(r rowScanner) (Task, error) {
	var (
		t                 Task
		requested         string
		started, finished sql.NullString
		lease             sql.NullString
		note, reportID    string
	)
	if err := r.Scan(&t.ID, &t.AgentID, &t.Kind, &t.Status, &requested, &started, &finished, &note, &reportID,
		&t.Attempts, &lease); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Task{}, ErrNotFound
		}
		return Task{}, err
	}
	t.RequestedAt, _ = time.Parse(time.RFC3339, requested)
	if started.Valid && started.String != "" {
		if ts, err := time.Parse(time.RFC3339, started.String); err == nil {
			t.StartedAt = &ts
		}
	}
	if finished.Valid && finished.String != "" {
		if ts, err := time.Parse(time.RFC3339, finished.String); err == nil {
			t.FinishedAt = &ts
		}
	}
	t.Note = note
	t.ReportID = reportID
	if lease.Valid && lease.String != "" {
		if ts, err := time.Parse(time.RFC3339, lease.String); err == nil {
			t.LeaseExpiresAt = &ts
		}
	}
	return t, nil
}

func taskID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate task id: %w", err)
	}
	return "TASK-" + hex.EncodeToString(b), nil
}

// CancelTask withdraws a scan request that no agent has claimed yet. A running
// scan cannot be cancelled from here: there is no command channel, so the honest
// move is to let it finish rather than pretend it stopped.
func (s *Store) CancelTask(ctx context.Context, agentID string) (int, error) {
	return s.CancelTaskID(ctx, agentID, "")
}

func (s *Store) CancelTaskID(ctx context.Context, agentID, taskID string) (int, error) {
	now := s.now()
	res, err := s.db.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?
		WHERE agent_id = ? AND status = ? AND (? = '' OR id = ?)`,
		TaskFailed, now.Format(time.RFC3339), "cancelled by operator", agentID, TaskQueued, taskID, taskID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, ErrNotFound
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`, agentID, now.Format(time.RFC3339), StateIdle, "cancelled", 0,
		"queued scan cancelled by operator")
	return int(n), err
}

// AdvanceSequence records the highest report sequence accepted from an agent.
// It is monotonic by construction: the caller only reaches this after verifying
// that the incoming sequence is greater than the stored one.
func (s *Store) AdvanceSequence(ctx context.Context, agentID string, sequence int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_sequence = ?
		WHERE id = ? AND last_sequence < ?`, sequence, agentID, sequence)
	return err
}

// TaskLease is how long a claimed scan may run before the server assumes the agent
// is gone and puts the work back. Generous enough for a full assessment on a slow
// package-heavy endpoint, short enough that a killed agent does not wedge the queue.
const TaskLease = 30 * time.Minute

// maxTaskAttempts bounds how often a task is retried after its lease expires.
const maxTaskAttempts = 3

// RequeueInterrupted returns this agent's own unfinished work to the queue
// immediately. The restarted agent knows its previous process died mid-scan,
// so there is no reason to wait out the lease; the lease remains the fallback
// for agents that never come back at all. The retry budget still applies so a
// restart loop cannot retry a scan forever.
func (s *Store) RequeueInterrupted(ctx context.Context, agentID string) (int, error) {
	now := s.now().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE agent_tasks
		SET status = ?, lease_expires_at = NULL, note = ?
		WHERE agent_id = ? AND status = ? AND attempts < ?`,
		TaskQueued, "interrupted: requeued after the agent restarted", agentID, TaskRunning, maxTaskAttempts)
	if err != nil {
		return 0, err
	}
	// Out-of-budget rows fail with a reason instead of cycling forever.
	_, _ = s.db.ExecContext(ctx, `UPDATE agent_tasks
		SET status = ?, lease_expires_at = NULL, finished_at = ?, note = ?
		WHERE agent_id = ? AND status = ? AND attempts >= ?`,
		TaskFailed, now, "interrupted repeatedly: retry budget exhausted", agentID, TaskRunning, maxTaskAttempts)
	n, _ := res.RowsAffected()
	return int(n), nil
}

// reapExpiredLeases returns work whose agent stopped reporting back to the queue.
// Called opportunistically before claiming or queueing, so no background goroutine
// is needed and correctness does not depend on a scheduler.
func (s *Store) reapExpiredLeases(ctx context.Context) {
	now := s.now().Format(time.RFC3339)
	// Retry while attempts remain...
	// Attempts count CLAIMS only (ClaimTask increments them). The reaper must not
	// count again, or every expiry would consume two attempts of the budget.
	_, _ = s.db.ExecContext(ctx, `UPDATE agent_tasks
		SET status = ?, lease_expires_at = NULL, note = ?
		WHERE status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at < ? AND attempts < ?`,
		TaskQueued, "lease expired; requeued", TaskRunning, now, maxTaskAttempts)
	// ...and give up afterwards, recording why rather than leaving it running forever.
	_, _ = s.db.ExecContext(ctx, `UPDATE agent_tasks
		SET status = ?, lease_expires_at = NULL, finished_at = ?, note = ?
		WHERE status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at < ? AND attempts >= ?`,
		TaskFailed, now, "lease expired: the agent did not report back", TaskRunning, now, maxTaskAttempts)
}
