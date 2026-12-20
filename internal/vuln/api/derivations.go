package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

// report_derivations is the durable outbox for post-receipt derived state.
//
// The receipt transaction writes the run and the outbox row together, so a
// crash or transient failure after commit leaves the report pending rather
// than silently missing remediation, Windows diagnostics, trend history, or
// the read model. Everything here is idempotent.

// processReportDerivation derives one report if its outbox row is not done.
func (s *Server) processReportDerivation(ctx context.Context, reportID string) error {
	s.derivationMu.Lock()
	defer s.derivationMu.Unlock()
	return s.processReportDerivationLocked(ctx, reportID, trends.SourceScan)
}

func (s *Server) processReportDerivationLocked(ctx context.Context, reportID, snapshotSource string) error {
	if s.store == nil || s.remediate == nil {
		return nil
	}
	var status string
	err := s.store.DB().QueryRowContext(ctx, `SELECT status FROM report_derivations WHERE report_id = ?`, reportID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		// Legacy/direct reports may not have an outbox row yet; create one.
		if _, eerr := s.store.EnsureReportDerivation(ctx, reportID, ""); eerr != nil {
			return eerr
		}
	} else if err != nil {
		return err
	} else if status == "done" {
		return nil
	}
	_, rep, err := s.store.AssessmentByID(ctx, reportID)
	if errors.Is(err, intel.ErrNoAssessment) {
		// Retention pruned the report: there is nothing left to derive.
		_ = s.store.MarkReportDerivationDone(ctx, reportID)
		return nil
	}
	if err != nil {
		return s.failDerivation(ctx, reportID, err)
	}
	// Refresh host in the outbox if it was created from a legacy row.
	if rep.Metadata.Host != "" {
		_, _ = s.store.DB().ExecContext(ctx, `UPDATE report_derivations SET host = ? WHERE report_id = ? AND host = ''`,
			rep.Metadata.Host, reportID)
	}
	if snapshotSource == "" {
		snapshotSource = trends.SourceScan
	}
	if _, _, derr := s.deriveReport(ctx, rep, snapshotSource); derr != nil {
		return s.failDerivation(ctx, reportID, derr)
	}
	if err := s.store.MarkReportDerivationDone(ctx, reportID); err != nil {
		s.log.Warn("mark report derivation done", "report", reportID, "err", err)
	}
	return nil
}

func (s *Server) failDerivation(ctx context.Context, reportID string, cause error) error {
	if merr := s.store.MarkReportDerivationFailed(ctx, reportID, cause.Error()); merr != nil {
		s.log.Warn("mark report derivation failed", "report", reportID, "err", merr)
	}
	s.log.Warn("report derivation failed; queued for repair", "report", reportID, "err", cause)
	return cause
}

// repairPendingDerivations processes unfinished outbox rows in bounded batches.
func (s *Server) repairPendingDerivations(ctx context.Context, limit int) (processed, failed int) {
	return s.repairPendingDerivationsWithSource(ctx, limit, trends.SourceScan)
}

func (s *Server) repairPendingDerivationsWithSource(ctx context.Context, limit int, snapshotSource string) (processed, failed int) {
	s.derivationMu.Lock()
	defer s.derivationMu.Unlock()
	rows, err := s.store.PendingReportDerivations(ctx, limit)
	if err != nil {
		s.log.Warn("list pending report derivations", "err", err)
		return 0, 0
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			break
		}
		if err := s.processReportDerivationLocked(ctx, row.ReportID, snapshotSource); err != nil {
			failed++
			continue
		}
		processed++
	}
	if processed > 0 || failed > 0 {
		s.log.Info("report derivation repair sweep", "processed", processed, "failed", failed)
	}
	return processed, failed
}

// startDerivations runs the startup backfill and a periodic repair loop. When
// background jobs are disabled (tests/one-shot), startup still repairs pending
// rows synchronously so crash recovery does not depend on the ticker.
func (s *Server) startDerivations() {
	ctx := context.Background()
	if n, err := s.store.BackfillReportDerivations(ctx); err != nil {
		s.log.Warn("enqueue report derivations", "err", err)
	} else if n > 0 {
		s.log.Info("report derivations enqueued for existing reports", "count", n)
	}
	// Startup repair is bounded; the rest continues in the background loop.
	batch := 50
	if s.opts.DisableBackgroundJobs {
		batch = 10000
	}
	s.repairPendingDerivationsWithSource(ctx, batch, trends.SourceBackfill)
	if s.opts.DisableBackgroundJobs {
		return
	}
	s.startSupervisedLoop(s.bgCtx, "derivations", 5*time.Second, false, func(ctx context.Context) error {
		_, failed := s.repairPendingDerivations(ctx, 100)
		if failed > 0 {
			return fmt.Errorf("%d report derivations failed", failed)
		}
		return nil
	})
}

// derivationStatusNow is the API/meta health view of the derivation outbox.
func (s *Server) derivationStatusNow(ctx context.Context) map[string]any {
	pending, failed, lastErr, err := s.store.DerivationSummary(ctx)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{
		"pending":    pending,
		"failed":     failed,
		"last_error": lastErr,
	}
}
