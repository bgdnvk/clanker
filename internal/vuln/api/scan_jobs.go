package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// Endpoint scans live in agent_tasks while the agent is working, and reports
// live in runs once they arrive. scan_jobs is the dashboard's single job
// timeline, so every completed or running endpoint scan is mirrored there too.
// The mirror is derived from agent_tasks (the source of truth for endpoint
// work) and is refreshed at startup, after task transitions and for active
// jobs on read, which also repairs lease expiry/requeue changes made inside the
// fleet store.

func parseJobTime(raw string) time.Time {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func clampJobPercent(p int) int {
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

// syncAgentScanJobs mirrors agent tasks into scan_jobs. Filters narrow the
// sweep to one agent and/or task; empty strings mean all. New queued tasks are
// deliberately not inserted into scan_jobs until claimed — queued requests are
// shown in the endpoint queue panel, while an existing job that is requeued is
// updated rather than duplicated.
func (s *Server) syncAgentScanJobs(ctx context.Context, agentID, taskID string) error {
	if s.fleet == nil {
		return nil
	}
	query := `SELECT t.id, t.agent_id, t.status, t.requested_at, t.started_at, t.finished_at,
		COALESCE(t.note,''), COALESCE(t.report_id,''), COALESCE(a.host,''),
		COALESCE(a.phase,''), COALESCE(a.percent,0), COALESCE(a.message,'')
		FROM agent_tasks t LEFT JOIN agents a ON a.id = t.agent_id
		WHERE t.kind = 'scan'`
	args := []any{}
	if agentID != "" {
		query += " AND t.agent_id = ?"
		args = append(args, agentID)
	}
	if taskID != "" {
		query += " AND t.id = ?"
		args = append(args, taskID)
	}
	query += " ORDER BY t.requested_at DESC, t.rowid DESC"

	rows, err := s.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	type taskRow struct {
		id, agentID, status, requested, note, reportID, host, phase, message string
		started, finished                                                    sql.NullString
		percent                                                              int
	}
	var tasks []taskRow
	for rows.Next() {
		var r taskRow
		if err := rows.Scan(&r.id, &r.agentID, &r.status, &r.requested, &r.started, &r.finished,
			&r.note, &r.reportID, &r.host, &r.phase, &r.percent, &r.message); err != nil {
			rows.Close()
			return err
		}
		tasks = append(tasks, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range tasks {
		if t.status == "queued" {
			// Only update an existing job (for example a task requeued after a
			// lease expiry); never create dashboard rows for queued requests.
			var exists int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM scan_jobs WHERE id = ?`, t.id).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
		}
		job, ok := agentTaskJob(t.id, t.status, t.requested, t.started, t.finished, t.note, t.reportID,
			t.host, t.phase, t.percent, t.message)
		if !ok {
			continue
		}
		if err := intel.UpsertJobTx(ctx, tx, job); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func agentTaskJob(id, status, requested string, started, finished sql.NullString, note, reportID,
	host, phase string, agentPercent int, message string) (intel.Job, bool) {
	startedAt := parseJobTime(requested)
	if started.Valid {
		if t := parseJobTime(started.String); !t.IsZero() {
			startedAt = t
		}
	}
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	var finishedAt *time.Time
	if finished.Valid {
		if t := parseJobTime(finished.String); !t.IsZero() {
			finishedAt = &t
		}
	}
	job := intel.Job{
		ID: id, Kind: "endpoint", Host: host, StartedAt: startedAt, FinishedAt: finishedAt,
		ReportID: reportID, Request: "agent",
	}
	switch status {
	case "queued":
		job.Status = intel.JobQueued
		job.Stage = "endpoint"
		job.StageDetail = note
		if job.StageDetail == "" {
			job.StageDetail = "waiting for endpoint"
		}
		job.Percent = 0
	case "running":
		job.Status = intel.JobRunning
		job.Stage = strings.TrimSpace(phase)
		if job.Stage == "" {
			job.Stage = "endpoint"
		}
		job.StageDetail = strings.TrimSpace(message)
		if job.StageDetail == "" {
			job.StageDetail = "endpoint scan running"
		}
		job.Percent = clampJobPercent(agentPercent)
		if job.Percent <= 0 {
			job.Percent = 5
		}
	case "done":
		job.Status = intel.JobDone
		job.Stage = "report"
		job.StageDetail = note
		job.Percent = 100
	case "failed":
		job.Status = intel.JobFailed
		if note == "cancelled by operator" {
			job.Status = intel.JobCanceled
			job.Stage = "cancelled"
		} else {
			job.Stage = "failed"
		}
		job.StageDetail = ""
		job.Error = note
		job.Percent = 100
	default:
		return intel.Job{}, false
	}
	return job, true
}

// syncAgentTaskJobs logs a mirroring failure without failing the agent request:
// the task source of truth is already committed, and startup/read repair will
// catch the job row up.
func (s *Server) syncAgentTaskJobs(ctx context.Context, agentID, taskID string) {
	if err := s.syncAgentScanJobs(ctx, agentID, taskID); err != nil {
		s.log.Warn("sync endpoint scan job failed", "agent", agentID, "task", taskID, "err", err)
	}
}

// reconcileActiveAgentJobs refreshes only endpoint jobs that are still active,
// keeping lease expiry/requeue transitions from leaving a stale running row.
func (s *Server) reconcileActiveAgentJobs(ctx context.Context) {
	if s.fleet == nil || s.store == nil {
		return
	}
	rows, err := s.store.DB().QueryContext(ctx, `SELECT id FROM scan_jobs
		WHERE kind = 'endpoint' AND status IN (?, ?)`, intel.JobQueued, intel.JobRunning)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if err := s.syncAgentScanJobs(ctx, "", id); err != nil {
			s.log.Debug("reconcile active agent job failed", "id", id, "err", err)
		}
	}
}

// backfillScanJobs creates the missing job rows for historical endpoint tasks
// and stored reports. It runs once at startup and is idempotent.
func (s *Server) backfillScanJobs(ctx context.Context) error {
	if s.fleet != nil {
		if err := s.syncAgentScanJobs(ctx, "", ""); err != nil {
			return err
		}
	}
	rows, err := s.store.DB().QueryContext(ctx, `SELECT r.id, r.host, r.started_at, r.finished_at, r.record
		FROM runs r
		WHERE NOT EXISTS (SELECT 1 FROM scan_jobs j WHERE j.report_id = r.id OR j.id = r.id)
			AND NOT EXISTS (SELECT 1 FROM agent_tasks t WHERE t.report_id = r.id)
		ORDER BY r.finished_at DESC, r.id DESC`)
	if err != nil {
		return err
	}
	type runRow struct {
		id, host, started, finished, record string
	}
	var runs []runRow
	for rows.Next() {
		var r runRow
		if err := rows.Scan(&r.id, &r.host, &r.started, &r.finished, &r.record); err != nil {
			rows.Close()
			return err
		}
		runs = append(runs, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(runs) == 0 {
		return nil
	}
	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, r := range runs {
		var rec model.RunRecord
		_ = json.Unmarshal([]byte(r.record), &rec)
		started := rec.StartedAt
		if started.IsZero() {
			started = parseJobTime(r.started)
		}
		finished := rec.FinishedAt
		if finished.IsZero() {
			finished = parseJobTime(r.finished)
		}
		if started.IsZero() {
			started = finished
		}
		if started.IsZero() {
			started = time.Now().UTC()
		}
		if finished.IsZero() {
			finished = started
		}
		kind := strings.TrimSpace(rec.Mode)
		if kind == "" || kind == "agent" {
			kind = "endpoint"
		}
		status := intel.JobDone
		errMsg := ""
		switch {
		case rec.Complete == nil:
			status = intel.JobFailed
			errMsg = "coverage unknown"
		case !*rec.Complete:
			status = intel.JobFailed
			errMsg = strings.Join(rec.IncompleteReasons, ", ")
			if errMsg == "" {
				errMsg = "assessment incomplete"
			}
		}
		job := intel.Job{
			ID: r.id, Kind: kind, Status: status, Host: r.host,
			StartedAt: started, FinishedAt: &finished, Stage: "report",
			Percent: 100, Error: errMsg, ReportID: r.id, Request: "backfill",
		}
		if err := intel.UpsertJobTx(ctx, tx, job); err != nil {
			return err
		}
	}
	return tx.Commit()
}
