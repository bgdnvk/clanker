package intel

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// Job status values surfaced by the HTTP API and the UI.
const (
	JobQueued   = "queued"
	JobRunning  = "running"
	JobDone     = "completed"
	JobFailed   = "failed"
	JobCanceled = "canceled"
)

// Job is one scan request and its progress.
type Job struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"` // local | network | sbom | endpoint | feeds
	Status      string     `json:"status"`
	Host        string     `json:"host,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Stage       string     `json:"stage,omitempty"`
	StageDetail string     `json:"stage_detail,omitempty"`
	Percent     int        `json:"percent"`
	Error       string     `json:"error,omitempty"`
	ReportID    string     `json:"report_id,omitempty"`
	Request     string     `json:"request,omitempty"`
}

// CreateJob records a new scan job.
func (s *Store) CreateJob(ctx context.Context, j Job) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO scan_jobs
		(id, kind, status, host, started_at, finished_at, stage, stage_detail, percent, error, report_id, request)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		j.ID, j.Kind, j.Status, j.Host, ts(j.StartedAt), nullTimePtr(j.FinishedAt),
		j.Stage, j.StageDetail, j.Percent, j.Error, j.ReportID, j.Request)
	return err
}

// UpsertJobTx inserts a job or updates an existing row in the caller's
// transaction. It lets a report receipt and its job outcome commit together, so
// a stored scan can never be missing its job record. An existing job keeps its
// original start time and any earlier report link when the update leaves those
// fields empty.
func UpsertJobTx(ctx context.Context, tx *sql.Tx, j Job) error {
	if j.StartedAt.IsZero() {
		j.StartedAt = time.Now().UTC()
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO scan_jobs
		(id, kind, status, host, started_at, finished_at, stage, stage_detail, percent, error, report_id, request)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			kind = excluded.kind,
			status = excluded.status,
			host = CASE WHEN excluded.host <> '' THEN excluded.host ELSE scan_jobs.host END,
			started_at = CASE WHEN scan_jobs.started_at <> '' THEN scan_jobs.started_at ELSE excluded.started_at END,
			finished_at = excluded.finished_at,
			stage = excluded.stage,
			stage_detail = excluded.stage_detail,
			percent = excluded.percent,
			error = excluded.error,
			report_id = CASE WHEN excluded.report_id <> '' THEN excluded.report_id ELSE scan_jobs.report_id END,
			request = CASE WHEN excluded.request <> '' THEN excluded.request ELSE scan_jobs.request END`,
		j.ID, j.Kind, j.Status, j.Host, ts(j.StartedAt), nullTimePtr(j.FinishedAt),
		j.Stage, j.StageDetail, j.Percent, j.Error, j.ReportID, j.Request)
	return err
}

// UpsertJob is UpsertJobTx outside an explicit transaction.
func (s *Store) UpsertJob(ctx context.Context, j Job) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := UpsertJobTx(ctx, tx, j); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateJobProgress writes a progress tick for a job that is still running.
// A cancelled or finished job must not receive further progress.
func (s *Store) UpdateJobProgress(ctx context.Context, id, stage, detail string, percent int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scan_jobs
		SET stage = ?, stage_detail = ?, percent = ? WHERE id = ? AND status = ?`,
		stage, detail, percent, id, JobRunning)
	return err
}

// FinishJob marks a running job terminal.
//
// The update is conditional on the job still being 'running': a cancelled job
// must not be flipped back to 'completed' by the goroutine that was doing the
// work, which is exactly what happened before cancellation propagated.
func (s *Store) FinishJob(ctx context.Context, id, status, reportID, errMsg string) error {
	_, err := s.FinishJobIfRunning(ctx, id, status, reportID, errMsg)
	return err
}

// FinishJobIfRunning is the conditional terminal transition: it reports
// whether the job was still running and therefore actually changed. Workers
// must only reconcile derived state when this returns true, so a cancellation
// that won the race cannot be followed by reconciliation or a revived job.
func (s *Store) FinishJobIfRunning(ctx context.Context, id, status, reportID, errMsg string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scan_jobs
		SET status = ?, finished_at = ?, report_id = ?, error = ?, percent = CASE WHEN ? = 'completed' THEN 100 ELSE percent END
		WHERE id = ? AND status = ?`,
		status, ts(time.Now().UTC()), reportID, errMsg, status, id, JobRunning)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CancelJob atomically moves a running job to canceled. It returns false when
// the job was already terminal (completed/failed/canceled) or did not exist.
func (s *Store) CancelJob(ctx context.Context, id, reason string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scan_jobs
		SET status = ?, finished_at = ?, error = ?
		WHERE id = ? AND status = ?`,
		JobCanceled, ts(time.Now().UTC()), reason, id, JobRunning)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// FailOrphanedJobs marks every job still 'running' as failed and returns how
// many rows it changed. Scan jobs live only in the serving process's memory,
// so when a new process starts, any row still marked running was orphaned by
// a crash or restart and can never progress again.
func (s *Store) FailOrphanedJobs(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scan_jobs SET status = ?, finished_at = ?, error = ?
		WHERE status = ?`, JobFailed, ts(time.Now().UTC()),
		"interrupted: server restarted before the job finished", JobRunning)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// GetJob loads one job.
func (s *Store) GetJob(ctx context.Context, id string) (*Job, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, kind, status, COALESCE(host,''), started_at,
		finished_at, COALESCE(stage,''), COALESCE(stage_detail,''), percent, COALESCE(error,''),
		COALESCE(report_id,''), COALESCE(request,'') FROM scan_jobs WHERE id = ?`, id)
	j, err := scanJob(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// ListJobs returns recent jobs, newest first.
func (s *Store) ListJobs(ctx context.Context, limit int) ([]Job, error) {
	return s.listJobs(ctx, limit, false)
}

// ListScanJobs returns recent assessment jobs, newest first. Feed-sync jobs
// share the jobs table for progress tracking but are not scans, so they must
// not appear as the "last scan job" in the dashboard.
func (s *Store) ListScanJobs(ctx context.Context, limit int) ([]Job, error) {
	return s.listJobs(ctx, limit, true)
}

func (s *Store) listJobs(ctx context.Context, limit int, excludeFeeds bool) ([]Job, error) {
	if limit <= 0 {
		limit = 50
	}
	where := ""
	if excludeFeeds {
		where = " WHERE kind <> 'feeds'"
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, status, COALESCE(host,''), started_at,
		finished_at, COALESCE(stage,''), COALESCE(stage_detail,''), percent, COALESCE(error,''),
		COALESCE(report_id,''), COALESCE(request,'') FROM scan_jobs`+where+` ORDER BY started_at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanJob(r rowScanner) (Job, error) {
	var (
		j        Job
		started  string
		finished sql.NullString
	)
	if err := r.Scan(&j.ID, &j.Kind, &j.Status, &j.Host, &started, &finished,
		&j.Stage, &j.StageDetail, &j.Percent, &j.Error, &j.ReportID, &j.Request); err != nil {
		return j, err
	}
	j.StartedAt, _ = time.Parse(time.RFC3339, started)
	if finished.Valid {
		t, err := time.Parse(time.RFC3339, finished.String)
		if err == nil {
			j.FinishedAt = &t
		}
	}
	return j, nil
}

func ts(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format(time.RFC3339)
}

func nullTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}

// RunSummary is one row of scan history.
type RunSummary struct {
	ID                string    `json:"id"`
	Host              string    `json:"host"`
	StartedAt         time.Time `json:"started_at"`
	FinishedAt        time.Time `json:"finished_at"`
	Findings          int       `json:"findings"`
	Actionable        int       `json:"actionable"`
	KEVCount          int       `json:"kev_count"`
	ToolVersion       string    `json:"tool_version,omitempty"`
	Mode              string    `json:"mode,omitempty"`
	Incomplete        bool      `json:"incomplete"`
	Complete          *bool     `json:"complete,omitempty"`
	IncompleteReasons []string  `json:"incomplete_reasons,omitempty"`
	ReportID          string    `json:"report_id"`
	// FindingIDs are the stable fingerprints recorded for the run (not exposed
	// over the API; used to compute first-seen dates).
	FindingIDs []string `json:"-"`
}

// ListRuns returns stored assessments, newest first.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]RunSummary, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, host, started_at, finished_at, record FROM runs
		ORDER BY finished_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	return collectRunSummaries(rows)
}

// LatestRunsPerHost returns the newest stored report per host.
func (s *Store) LatestRunsPerHost(ctx context.Context) ([]RunSummary, error) {
	// One row per host even when two runs share a finish time: the id breaks
	// the tie deterministically.
	rows, err := s.db.QueryContext(ctx, `WITH ranked AS (
			SELECT id, host, started_at, finished_at, record,
			       ROW_NUMBER() OVER (PARTITION BY host ORDER BY finished_at DESC, id DESC) AS rn
			FROM runs)
		SELECT id, host, started_at, finished_at, record FROM ranked WHERE rn = 1 ORDER BY host`)
	if err != nil {
		return nil, err
	}
	return collectRunSummaries(rows)
}

// AllHostRuns returns every stored run summary for one host, newest first.
// Used by the read-model projector; the result is scoped to a single host.
func (s *Store) AllHostRuns(ctx context.Context, host string) ([]RunSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host, started_at, finished_at, record FROM runs
		WHERE host = ? ORDER BY finished_at DESC, id DESC`, host)
	if err != nil {
		return nil, err
	}
	return collectRunSummaries(rows)
}

// ListHostRuns limits the requested host's history independently of fleet traffic.
func (s *Store) ListHostRuns(ctx context.Context, host string, limit int) ([]RunSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host, started_at, finished_at, record FROM runs
        WHERE host = ? ORDER BY finished_at DESC, id DESC LIMIT ?`, host, limit)
	if err != nil {
		return nil, err
	}
	return collectRunSummaries(rows)
}

// WalkRunSummaries reads only the small history records, newest first. The
// visitor must not query the store until the cursor has been closed.
func (s *Store) WalkRunSummaries(ctx context.Context, visit func(RunSummary)) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host, started_at, finished_at, record FROM runs
        ORDER BY finished_at DESC, id DESC`)
	if err != nil {
		return err
	}
	return walkRunSummaries(rows, visit)
}

func collectRunSummaries(rows *sql.Rows) ([]RunSummary, error) {
	var out []RunSummary
	err := walkRunSummaries(rows, func(r RunSummary) { out = append(out, r) })
	return out, err
}

func walkRunSummaries(rows *sql.Rows, visit func(RunSummary)) error {
	defer rows.Close()

	for rows.Next() {
		var (
			id, host, started, finished, record string
		)
		if err := rows.Scan(&id, &host, &started, &finished, &record); err != nil {
			return err
		}
		var rec model.RunRecord
		if err := json.Unmarshal([]byte(record), &rec); err != nil {
			return err
		}
		rs := RunSummary{
			Complete: rec.Complete, Incomplete: rec.Complete == nil || !*rec.Complete,
			IncompleteReasons: rec.IncompleteReasons, Mode: rec.Mode, ToolVersion: rec.ToolVersion,
			ID: id, Host: host, Findings: rec.FindingCount, Actionable: rec.Actionable,
			KEVCount: rec.KEVCount, ReportID: id, FindingIDs: rec.FindingIDs,
		}
		rs.StartedAt, _ = time.Parse(time.RFC3339, started)
		rs.FinishedAt, _ = time.Parse(time.RFC3339, finished)
		visit(rs)
	}
	return rows.Err()
}

// ReportByID returns the stored report JSON for a run.
func (s *Store) ReportByID(ctx context.Context, id string) ([]byte, error) {
	row := s.db.QueryRowContext(ctx, `SELECT report FROM runs WHERE id = ?`, id)
	var payload string
	if err := row.Scan(&payload); err != nil {
		return nil, err
	}
	return []byte(payload), nil
}

// SetSettings stores several preferences atomically. Callers validate every
// field before calling so a bad value can never leave a partial write.
func (s *Store) SetSettings(ctx context.Context, vals map[string]string) error {
	if len(vals) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO settings (k, v) VALUES (?,?)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for k, v := range vals {
		if _, err := stmt.ExecContext(ctx, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetSetting stores a UI preference.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (k, v) VALUES (?,?)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v`, key, value)
	return err
}

// Setting reads one UI preference.
func (s *Store) Setting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM settings WHERE k = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// Settings returns all stored preferences.
func (s *Store) Settings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT k, v FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}
