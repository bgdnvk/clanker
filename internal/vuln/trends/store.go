// Package trends stores immutable per-asset vulnerability snapshots for the
// historical posture chart.
//
// A snapshot is derived only from a complete, successfully processed report.
// Reports remain the evidence record; snapshots are a compact, indexed view that
// survives report retention pruning and is never rewritten after creation.
package trends

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

// ErrIncompleteAssessment is returned when a caller tries to store a snapshot
// for a failed or incomplete assessment as though it were a successful scan.
var ErrIncompleteAssessment = errors.New("cannot snapshot an incomplete assessment")

const (
	ScanStatusCompleted = "completed"
	SourceScan          = "scan"
	SourceBackfill      = "backfill"
)

const schema = `
CREATE TABLE IF NOT EXISTS asset_vulnerability_snapshots (
  id                       INTEGER PRIMARY KEY AUTOINCREMENT,
  asset                    TEXT NOT NULL,
  scan_id                  TEXT NOT NULL,
  completed_at             TEXT NOT NULL,
  scan_status              TEXT NOT NULL DEFAULT 'completed',
  assessment_complete      INTEGER NOT NULL DEFAULT 0,
  total                    INTEGER NOT NULL DEFAULT 0,
  critical                 INTEGER NOT NULL DEFAULT 0,
  high                     INTEGER NOT NULL DEFAULT 0,
  medium                   INTEGER NOT NULL DEFAULT 0,
  low                      INTEGER NOT NULL DEFAULT 0,
  informational            INTEGER NOT NULL DEFAULT 0,
  unknown                  INTEGER NOT NULL DEFAULT 0,
  kev_count                INTEGER NOT NULL DEFAULT 0,
  newly_detected           INTEGER,
  remediated               INTEGER,
  reopened                 INTEGER,
  net_change               INTEGER,
  tool_version             TEXT NOT NULL DEFAULT '',
  advisory_version         TEXT NOT NULL DEFAULT '',
  detection_policy_version TEXT NOT NULL DEFAULT '',
  advisory_changed         INTEGER NOT NULL DEFAULT 0,
  detection_changed        INTEGER NOT NULL DEFAULT 0,
  incomplete_reasons       TEXT NOT NULL DEFAULT '',
  source                   TEXT NOT NULL DEFAULT 'scan',
  finding_fingerprints     TEXT NOT NULL DEFAULT '[]',
  created_at               TEXT NOT NULL,
  UNIQUE(asset, scan_id)
);
CREATE INDEX IF NOT EXISTS idx_asset_vuln_snapshots_asset_time
  ON asset_vulnerability_snapshots(asset, completed_at, scan_id);
CREATE TRIGGER IF NOT EXISTS asset_vulnerability_snapshots_immutable_update
BEFORE UPDATE ON asset_vulnerability_snapshots
BEGIN
  SELECT RAISE(ABORT, 'asset vulnerability snapshots are immutable');
END;
CREATE TRIGGER IF NOT EXISTS asset_vulnerability_snapshots_immutable_delete
BEFORE DELETE ON asset_vulnerability_snapshots
BEGIN
  SELECT RAISE(ABORT, 'asset vulnerability snapshots are immutable');
END;
`

// Store owns the snapshot table in the shared SQLite database.
type Store struct {
	db *sql.DB
	// Now is injectable for deterministic tests.
	Now func() time.Time
}

// Snapshot is one immutable completed-assessment posture for an asset.
type Snapshot struct {
	ID          int64  `json:"-"`
	Asset       string `json:"asset"`
	ScanID      string `json:"scan_id"`
	CompletedAt string `json:"completed_at"`

	Total         int `json:"total"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	Informational int `json:"informational"`
	Unknown       int `json:"unknown"`
	KEVCount      int `json:"kev_count"`

	NewlyDetected *int `json:"newly_detected"`
	Remediated    *int `json:"remediated"`
	Reopened      *int `json:"reopened"`
	NetChange     *int `json:"net_change"`

	ScanStatus         string   `json:"scan_status"`
	AssessmentComplete bool     `json:"assessment_complete"`
	ToolVersion        string   `json:"tool_version,omitempty"`
	AdvisoryVersion    string   `json:"advisory_version,omitempty"`
	AdvisoryChanged    bool     `json:"advisory_changed"`
	DetectionChanged   bool     `json:"detection_changed"`
	Source             string   `json:"source"`
	IncompleteReasons  []string `json:"incomplete_reasons,omitempty"`
}

// SnapshotInput is the derived posture passed to Record.
type SnapshotInput struct {
	Asset                  string
	ScanID                 string
	CompletedAt            time.Time
	ScanStatus             string
	AssessmentComplete     bool
	Total                  int
	Critical               int
	High                   int
	Medium                 int
	Low                    int
	Informational          int
	Unknown                int
	KEVCount               int
	ToolVersion            string
	AdvisoryVersion        string
	DetectionPolicyVersion string
	FindingFingerprints    []string
	// Reopened is the number of remediation items reopened by this scan, when
	// known. Nil means the historical event was not recorded (legacy backfill).
	Reopened          *int
	Source            string
	IncompleteReasons []string
}

// BuildOptions controls snapshot derivation from a report.
type BuildOptions struct {
	// CompletedAt is used when the report carries no finished timestamp.
	CompletedAt time.Time
	// Reopened is the reconcile reopen count, when available.
	Reopened *int
	Source   string
}

// Available summarizes the snapshots stored for an asset.
type Available struct {
	TotalSnapshots int        `json:"total_snapshots"`
	FirstScanAt    *time.Time `json:"first_scan_at,omitempty"`
	LastScanAt     *time.Time `json:"last_scan_at,omitempty"`
}

// New creates the snapshot schema on db. It is additive and safe on existing
// databases; historical snapshots are never modified by schema creation.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("trends: nil database")
	}
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		return nil, err
	}
	if db == nil {
		return nil, errors.New("trends store requires a database")
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initialise vulnerability trend snapshots: %w", err)
	}
	return &Store{db: db, Now: time.Now}, nil
}

func (s *Store) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func parseTime(raw string) (time.Time, bool) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ReportComplete reports whether a report may contribute a successful trend
// point: declared complete, with no errors or incomplete reasons, and every
// recorded evidence scope complete.
func ReportComplete(rep model.Report) bool {
	if rep.Metadata.Complete == nil || !*rep.Metadata.Complete {
		return false
	}
	if len(rep.Metadata.Errors) > 0 || len(rep.Metadata.IncompleteReasons) > 0 {
		return false
	}
	return rep.Metadata.AllScopesComplete()
}

// FromReport derives a snapshot from a complete report. It returns false for
// incomplete/failed reports and never fabricates counts.
func FromReport(rep model.Report, opts BuildOptions) (SnapshotInput, bool) {
	if !ReportComplete(rep) {
		return SnapshotInput{}, false
	}
	host := strings.TrimSpace(rep.Metadata.Host)
	scanID := strings.TrimSpace(rep.ReportID)
	if host == "" || scanID == "" {
		return SnapshotInput{}, false
	}
	completed := opts.CompletedAt
	if rep.Metadata.FinishedAt != nil && !rep.Metadata.FinishedAt.IsZero() {
		completed = *rep.Metadata.FinishedAt
	}
	if completed.IsZero() {
		return SnapshotInput{}, false
	}

	kept, _, _ := report.FilterSuppressed(rep)
	in := SnapshotInput{
		Asset: host, ScanID: scanID, CompletedAt: completed.UTC(),
		ScanStatus: ScanStatusCompleted, AssessmentComplete: true,
		ToolVersion:            strings.TrimSpace(rep.Metadata.ToolVersion),
		AdvisoryVersion:        advisoryVersion(rep.Metadata.FeedFreshness),
		DetectionPolicyVersion: detectionPolicyVersion(rep.Metadata.DetectionPolicy, rep.Metadata.Mode),
		Reopened:               opts.Reopened,
		Source:                 firstNonEmpty(opts.Source, SourceScan),
	}
	fps := map[string]bool{}
	for _, f := range kept {
		if f.Affected == model.ApplicabilityNotAffected {
			continue
		}
		in.Total++
		if f.CISAKEV {
			in.KEVCount++
		}
		switch normalizeSeverity(f.Severity) {
		case "critical":
			in.Critical++
		case "high":
			in.High++
		case "medium":
			in.Medium++
		case "low":
			in.Low++
		case "none":
			// The existing severity model's "none" severity is the closest
			// informational band; it is counted separately so severity totals
			// remain additive.
			in.Informational++
		default:
			in.Unknown++
		}
		fps[model.FindingFingerprint(f)] = true
	}
	in.FindingFingerprints = make([]string, 0, len(fps))
	for fp := range fps {
		in.FindingFingerprints = append(in.FindingFingerprints, fp)
	}
	sort.Strings(in.FindingFingerprints)
	return in, true
}

func normalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high", "medium", "low", "none":
		return strings.ToLower(strings.TrimSpace(sev))
	default:
		return "unknown"
	}
}

func advisoryVersion(feeds []model.FeedState) string {
	if len(feeds) == 0 {
		return ""
	}
	parts := make([]string, 0, len(feeds))
	for _, f := range feeds {
		source := strings.ToUpper(strings.TrimSpace(f.Source))
		if source == "" {
			continue
		}
		ts := ""
		if f.LastSync != nil && !f.LastSync.IsZero() {
			ts = f.LastSync.UTC().Format(time.RFC3339)
		}
		parts = append(parts, fmt.Sprintf("%s=%s#%d", source, ts, f.Records))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func detectionPolicyVersion(policies []string, mode string) string {
	clean := make([]string, 0, len(policies))
	for _, p := range policies {
		if s := strings.TrimSpace(p); s != "" {
			clean = append(clean, s)
		}
	}
	sort.Strings(clean)
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(mode)) + "\x00" + strings.Join(clean, "\x00")))
	return "v1:" + hex.EncodeToString(h[:8])
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Record stores an immutable snapshot. Duplicate scan processing is idempotent
// (second call returns created=false). Incomplete inputs are refused.
func (s *Store) Record(ctx context.Context, in SnapshotInput) (bool, error) {
	in.Asset = strings.TrimSpace(in.Asset)
	in.ScanID = strings.TrimSpace(in.ScanID)
	if in.Asset == "" || in.ScanID == "" {
		return false, errors.New("snapshot needs asset and scan_id")
	}
	if !in.AssessmentComplete || (in.ScanStatus != "" && !strings.EqualFold(in.ScanStatus, ScanStatusCompleted)) {
		return false, ErrIncompleteAssessment
	}
	if in.CompletedAt.IsZero() {
		return false, errors.New("snapshot needs completed_at")
	}
	if in.ScanStatus == "" {
		in.ScanStatus = ScanStatusCompleted
	}
	if in.Source == "" {
		in.Source = SourceScan
	}
	fps := append([]string(nil), in.FindingFingerprints...)
	sort.Strings(fps)
	fpJSON, err := json.Marshal(fps)
	if err != nil {
		return false, err
	}
	completed := formatTime(in.CompletedAt)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	// Keep one spelling per asset: if snapshots exist under another case, attach
	// this snapshot to the existing spelling so lookups and deltas stay unbroken.
	var canonical string
	if err := tx.QueryRowContext(ctx, `SELECT asset FROM asset_vulnerability_snapshots
		WHERE lower(asset) = lower(?) ORDER BY CASE WHEN asset = ? THEN 0 ELSE 1 END, asset LIMIT 1`,
		in.Asset, in.Asset).Scan(&canonical); err == nil {
		in.Asset = canonical
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM asset_vulnerability_snapshots WHERE lower(asset) = lower(?) AND scan_id = ?`,
		in.Asset, in.ScanID).Scan(&exists); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	type previous struct {
		total     int
		fps       []string
		advisory  string
		tool      string
		detection string
	}
	var prev *previous
	row := tx.QueryRowContext(ctx, `SELECT total, finding_fingerprints, advisory_version, tool_version, detection_policy_version
		FROM asset_vulnerability_snapshots
		WHERE lower(asset) = lower(?) AND assessment_complete = 1 AND scan_status = 'completed'
		  AND (completed_at < ? OR (completed_at = ? AND scan_id < ?))
		ORDER BY completed_at DESC, scan_id DESC LIMIT 1`,
		in.Asset, completed, completed, in.ScanID)
	var p previous
	var prevFPs string
	if err := row.Scan(&p.total, &prevFPs, &p.advisory, &p.tool, &p.detection); err == nil {
		_ = json.Unmarshal([]byte(prevFPs), &p.fps)
		prev = &p
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	var newlyPtr, remedPtr, netPtr *int
	advisoryChanged, detectionChanged := 0, 0
	if prev != nil {
		curSet := make(map[string]bool, len(fps))
		for _, fp := range fps {
			curSet[fp] = true
		}
		prevSet := make(map[string]bool, len(prev.fps))
		for _, fp := range prev.fps {
			prevSet[fp] = true
		}
		newCount, remCount := 0, 0
		for fp := range curSet {
			if !prevSet[fp] {
				newCount++
			}
		}
		for fp := range prevSet {
			if !curSet[fp] {
				remCount++
			}
		}
		net := in.Total - prev.total
		newlyPtr, remedPtr, netPtr = &newCount, &remCount, &net
		if (in.AdvisoryVersion != "" || prev.advisory != "") && in.AdvisoryVersion != prev.advisory {
			advisoryChanged = 1
		}
		if in.ToolVersion != prev.tool || in.DetectionPolicyVersion != prev.detection {
			detectionChanged = 1
		}
	}

	var reopened any
	if in.Reopened != nil {
		reopened = *in.Reopened
	}
	var newly, remed, net any
	if newlyPtr != nil {
		newly, remed, net = *newlyPtr, *remedPtr, *netPtr
	}
	reasons, _ := json.Marshal([]string{})
	if in.IncompleteReasons != nil {
		reasons, _ = json.Marshal(in.IncompleteReasons)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO asset_vulnerability_snapshots
		(asset, scan_id, completed_at, scan_status, assessment_complete, total, critical, high, medium, low,
		 informational, unknown, kev_count, newly_detected, remediated, reopened, net_change,
		 tool_version, advisory_version, detection_policy_version, advisory_changed, detection_changed,
		 incomplete_reasons, source, finding_fingerprints, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(asset, scan_id) DO NOTHING`,
		in.Asset, in.ScanID, completed, in.ScanStatus, 1, in.Total, in.Critical, in.High, in.Medium, in.Low,
		in.Informational, in.Unknown, in.KEVCount, newly, remed, reopened, net,
		in.ToolVersion, in.AdvisoryVersion, in.DetectionPolicyVersion, advisoryChanged, detectionChanged,
		string(reasons), in.Source, string(fpJSON), formatTime(s.now()))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// List returns completed snapshots for one asset in chronological order,
// optionally bounded by from/to.
func (s *Store) List(ctx context.Context, asset string, from, to *time.Time) ([]Snapshot, error) {
	q := `SELECT id, asset, scan_id, completed_at, scan_status, assessment_complete,
		total, critical, high, medium, low, informational, unknown, kev_count,
		newly_detected, remediated, reopened, net_change,
		tool_version, advisory_version, advisory_changed, detection_changed, source, incomplete_reasons
		FROM asset_vulnerability_snapshots
		WHERE lower(asset) = lower(?) AND assessment_complete = 1 AND scan_status = 'completed'`
	args := []any{strings.TrimSpace(asset)}
	if from != nil {
		q += ` AND completed_at >= ?`
		args = append(args, formatTime(*from))
	}
	if to != nil {
		q += ` AND completed_at <= ?`
		args = append(args, formatTime(*to))
	}
	q += ` ORDER BY completed_at ASC, scan_id ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Snapshot{}
	for rows.Next() {
		var (
			snap          Snapshot
			reasonsJSON   string
			advisoryCh    int
			detectionCh   int
			newly, remed  sql.NullInt64
			reopened, net sql.NullInt64
			completeInt   int
		)
		if err := rows.Scan(&snap.ID, &snap.Asset, &snap.ScanID, &snap.CompletedAt, &snap.ScanStatus,
			&completeInt, &snap.Total, &snap.Critical, &snap.High, &snap.Medium, &snap.Low,
			&snap.Informational, &snap.Unknown, &snap.KEVCount, &newly, &remed, &reopened, &net,
			&snap.ToolVersion, &snap.AdvisoryVersion, &advisoryCh, &detectionCh, &snap.Source, &reasonsJSON); err != nil {
			return nil, err
		}
		snap.AssessmentComplete = completeInt != 0
		if newly.Valid {
			v := int(newly.Int64)
			snap.NewlyDetected = &v
		}
		if remed.Valid {
			v := int(remed.Int64)
			snap.Remediated = &v
		}
		if reopened.Valid {
			v := int(reopened.Int64)
			snap.Reopened = &v
		}
		if net.Valid {
			v := int(net.Int64)
			snap.NetChange = &v
		}
		snap.AdvisoryChanged = advisoryCh != 0
		snap.DetectionChanged = detectionCh != 0
		if reasonsJSON != "" {
			_ = json.Unmarshal([]byte(reasonsJSON), &snap.IncompleteReasons)
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

// Available returns snapshot coverage metadata for an asset regardless of range.
func (s *Store) Available(ctx context.Context, asset string) (Available, error) {
	var out Available
	var first, last sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(completed_at), MAX(completed_at)
		FROM asset_vulnerability_snapshots
		WHERE lower(asset) = lower(?) AND assessment_complete = 1 AND scan_status = 'completed'`,
		strings.TrimSpace(asset)).Scan(&out.TotalSnapshots, &first, &last)
	if err != nil {
		return out, err
	}
	if first.Valid {
		if t, ok := parseTime(first.String); ok {
			out.FirstScanAt = &t
		}
	}
	if last.Valid {
		if t, ok := parseTime(last.String); ok {
			out.LastScanAt = &t
		}
	}
	return out, nil
}

// HasAsset reports whether any snapshot (or any assessment) has been stored for
// the asset. It lets the API distinguish an unknown asset from an asset with no
// completed scans yet.
func (s *Store) HasAsset(ctx context.Context, asset string) (bool, error) {
	asset = strings.TrimSpace(asset)
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM asset_vulnerability_snapshots WHERE lower(asset) = lower(?)`, asset).Scan(&n); err == nil && n > 0 {
		return true, nil
	}
	var runs int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE lower(host) = lower(?)`, asset).Scan(&runs)
	if err != nil {
		// The runs table may not exist in a standalone trends test database.
		return n > 0, nil
	}
	return runs > 0, nil
}

type pendingRun struct {
	id       string
	host     string
	finished string
}

// BackfillFromRuns creates missing snapshots from historical stored reports.
// Existing snapshots are never modified; incomplete reports are skipped.
func (s *Store) BackfillFromRuns(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id, r.host, r.finished_at, r.record
		FROM runs r
		LEFT JOIN asset_vulnerability_snapshots s ON lower(s.asset) = lower(r.host) AND s.scan_id = r.id
		WHERE s.id IS NULL
		ORDER BY r.host ASC, r.finished_at ASC, r.id ASC`)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return 0, nil
		}
		return 0, err
	}
	var pending []pendingRun
	for rows.Next() {
		var id, host, finished, record string
		if err := rows.Scan(&id, &host, &finished, &record); err != nil {
			rows.Close()
			return 0, err
		}
		var rec model.RunRecord
		_ = json.Unmarshal([]byte(record), &rec)
		// Explicitly incomplete runs are skipped without reading their report.
		// Legacy records with no Complete flag are inspected from the report
		// itself (FromReport requires complete metadata/scopes).
		if (rec.Complete != nil && !*rec.Complete) || len(rec.IncompleteReasons) > 0 {
			continue
		}
		pending = append(pending, pendingRun{id: id, host: host, finished: finished})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	created := 0
	for _, run := range pending {
		if err := ctx.Err(); err != nil {
			return created, err
		}
		var payload string
		if err := s.db.QueryRowContext(ctx, `SELECT report FROM runs WHERE id = ?`, run.id).Scan(&payload); err != nil {
			continue
		}
		var rep model.Report
		if err := json.Unmarshal([]byte(payload), &rep); err != nil {
			continue
		}
		finished, _ := parseTime(run.finished)
		in, ok := FromReport(rep, BuildOptions{CompletedAt: finished, Source: SourceBackfill})
		if !ok {
			continue
		}
		okCreated, err := s.Record(ctx, in)
		if err != nil {
			if errors.Is(err, ErrIncompleteAssessment) {
				continue
			}
			return created, err
		}
		if okCreated {
			created++
		}
	}
	return created, nil
}
