package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

var (
	errSequence        = errors.New("submission sequence already used")
	errReceiptConflict = errors.New("report id already used")
)

// acceptReport commits the immutable receipt, current fleet evidence and
// task outcome together. An ACK lost after commit is safe to request again.
func (s *Server) acceptReport(ctx context.Context, rec model.RunRecord, payload []byte) (bool, int64, error) {
	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback()
	var last int64
	if err := tx.QueryRowContext(ctx, "SELECT last_sequence FROM agents WHERE id = ? AND revoked = 0", rec.AgentID).Scan(&last); err != nil {
		return false, 0, err
	}
	var record []byte
	err = tx.QueryRowContext(ctx, "SELECT record FROM runs WHERE id = ?", rec.ID).Scan(&record)
	switch {
	case err == nil:
		var old model.RunRecord
		if json.Unmarshal(record, &old) != nil || old.AgentID != rec.AgentID || old.TaskID != rec.TaskID ||
			old.Attempt != rec.Attempt || old.Digest != rec.Digest || old.Sequence != rec.Sequence {
			return false, last, errReceiptConflict
		}
		if rec.TaskID == "" && rec.Sequence > 0 && rec.Sequence < last {
			return false, last, errSequence
		}
		// ACK-losing retry: if derived state never completed (crash or a
		// transient derivation error), enqueue repair now instead of treating
		// the duplicate as proof that everything was derived.
		var status string
		derr := tx.QueryRowContext(ctx, `SELECT status FROM report_derivations WHERE report_id = ?`, rec.ID).Scan(&status)
		if errors.Is(derr, sql.ErrNoRows) {
			now := s.opts.Now().UTC().Format(time.RFC3339)
			if _, err := tx.ExecContext(ctx, `INSERT INTO report_derivations
				(report_id, host, status, enqueued_at, updated_at) VALUES (?,?,'pending',?,?)`,
				rec.ID, rec.Host, now, now); err != nil {
				return false, last, err
			}
			if err := tx.Commit(); err != nil {
				return false, last, err
			}
		} else if derr != nil {
			return false, last, derr
		} else if status != "done" {
			now := s.opts.Now().UTC().Format(time.RFC3339)
			if _, err := tx.ExecContext(ctx, `UPDATE report_derivations
				SET status='pending', updated_at=? WHERE report_id=? AND status <> 'done'`, now, rec.ID); err != nil {
				return false, last, err
			}
			if err := tx.Commit(); err != nil {
				return false, last, err
			}
		}
		return true, last, nil
	case !errors.Is(err, sql.ErrNoRows):
		return false, last, err
	}
	if rec.Sequence > 0 && rec.Sequence <= last {
		return false, last, errSequence
	}
	now := s.opts.Now().UTC().Format(time.RFC3339)
	state := fleet.StateIdle
	note := fmt.Sprintf("reported %d findings", rec.FindingCount)
	jobStatus := intel.JobDone
	jobError := ""
	if rec.Complete == nil || !*rec.Complete {
		jobStatus = intel.JobFailed
		jobError = "coverage not declared"
		if len(rec.IncompleteReasons) != 0 {
			jobError = strings.Join(rec.IncompleteReasons, ", ")
		}
		if runes := []rune(jobError); len(runes) > 500 {
			jobError = string(runes[:500])
		}
	}
	if rec.TaskID != "" {
		status := fleet.TaskDone
		if jobStatus == intel.JobFailed {
			status, state = fleet.TaskFailed, fleet.StateError
			note = "incomplete: " + jobError
			if runes := []rune(note); len(runes) > 500 {
				note = string(runes[:500])
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?,
			note = ?, report_id = ?, lease_expires_at = NULL
			WHERE id = ? AND agent_id = ? AND status = ? AND attempts = ? AND lease_expires_at >= ?`,
			status, now, note, rec.ID, rec.TaskID, rec.AgentID, fleet.TaskRunning, rec.Attempt, now)
		if err != nil {
			return false, last, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, last, fleet.ErrStaleAttempt
		}
	}
	if err := intel.SaveRunTx(ctx, tx, rec, payload); err != nil {
		return false, last, err
	}
	// Keep the scan-job timeline in step with the accepted report in the same
	// transaction: every scan (including standalone endpoint reports) has a job.
	jobID := rec.ID
	if rec.TaskID != "" {
		jobID = rec.TaskID
	}
	finishedAt := rec.FinishedAt
	if finishedAt.IsZero() {
		finishedAt = s.opts.Now().UTC()
	}
	startedAt := rec.StartedAt
	if startedAt.IsZero() {
		startedAt = finishedAt
	}
	if err := intel.UpsertJobTx(ctx, tx, intel.Job{
		ID: jobID, Kind: "endpoint", Status: jobStatus, Host: rec.Host,
		StartedAt: startedAt, FinishedAt: &finishedAt, Stage: "report",
		StageDetail: note, Percent: 100, Error: jobError, ReportID: rec.ID,
		Request: "agent-report",
	}); err != nil {
		return false, last, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET last_sequence = MAX(last_sequence, ?),
		last_report_id = ?, findings = ?, last_seen = ?, state = ?, phase = ?, percent = 100, message = ?
		WHERE id = ?`, rec.Sequence, rec.ID, rec.FindingCount, now, state, state, note, rec.AgentID); err != nil {
		return false, last, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events(agent_id, at, state, phase, percent, message)
		VALUES (?, ?, ?, 'report', 100, ?)`, rec.AgentID, now, state, note); err != nil {
		return false, last, err
	}
	return false, last, tx.Commit()
}
