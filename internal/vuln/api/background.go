package api

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"
)

// Background-loop supervision.
//
// Every long-lived loop runs inside invokeLoop, which catches panics, records
// the failure and lets the next tick retry instead of letting one panic kill the
// loop silently. Status is exposed on /api/meta.background (authenticated) and
// summarized by /api/ready.

type bgLoopStatus struct {
	name            string
	IntervalSeconds int        `json:"interval_seconds"`
	Runs            int64      `json:"runs"`
	Panics          int64      `json:"panics"`
	Failures        int64      `json:"consecutive_failures"`
	LastStartedAt   *time.Time `json:"last_started_at,omitempty"`
	LastFinishedAt  *time.Time `json:"last_finished_at,omitempty"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	LastErrorAt     *time.Time `json:"last_error_at,omitempty"`
	NextDueAt       *time.Time `json:"next_due_at,omitempty"`
}

func (s *Server) registerLoop(name string, interval time.Duration) {
	s.bgLoopMu.Lock()
	defer s.bgLoopMu.Unlock()
	if s.bgLoops == nil {
		s.bgLoops = map[string]*bgLoopStatus{}
	}
	status := &bgLoopStatus{name: name, IntervalSeconds: int(interval / time.Second)}
	if existing := s.bgLoops[name]; existing != nil {
		status = existing
		status.IntervalSeconds = int(interval / time.Second)
	}
	s.bgLoops[name] = status
}

// startSupervisedLoop runs run immediately (when immediate is true) and then on
// every interval until ctx is cancelled. A panic or error is recorded and the
// loop keeps its schedule.
func (s *Server) startSupervisedLoop(ctx context.Context, name string, interval time.Duration, immediate bool, run func(context.Context) error) {
	s.registerLoop(name, interval)
	go func() {
		if immediate {
			s.invokeLoop(ctx, name, interval, run)
		} else {
			s.setNextDue(name, interval)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.invokeLoop(ctx, name, interval, run)
			}
		}
	}()
}

func (s *Server) setNextDue(name string, interval time.Duration) {
	next := s.opts.Now().Add(interval)
	s.bgLoopMu.Lock()
	defer s.bgLoopMu.Unlock()
	if st := s.bgLoops[name]; st != nil {
		st.NextDueAt = &next
	}
}

func (s *Server) invokeLoop(ctx context.Context, name string, interval time.Duration, run func(context.Context) error) {
	started := s.opts.Now()
	s.bgLoopMu.Lock()
	st := s.bgLoops[name]
	if st == nil {
		st = &bgLoopStatus{name: name, IntervalSeconds: int(interval / time.Second)}
		if s.bgLoops == nil {
			s.bgLoops = map[string]*bgLoopStatus{}
		}
		s.bgLoops[name] = st
	}
	st.Runs++
	st.LastStartedAt = &started
	s.bgLoopMu.Unlock()

	var err error
	var panicked any
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = r
				s.log.Error("background loop panicked; it will retry on the next tick", "loop", name, "panic", r, "stack", string(debug.Stack()))
			}
		}()
		err = run(ctx)
	}()
	finished := s.opts.Now()
	next := finished.Add(interval)

	s.bgLoopMu.Lock()
	defer s.bgLoopMu.Unlock()
	if st = s.bgLoops[name]; st == nil {
		return
	}
	st.LastFinishedAt = &finished
	st.NextDueAt = &next
	if panicked != nil {
		st.Panics++
		st.Failures++
		st.LastError = fmt.Sprintf("panic: %v", panicked)
		st.LastErrorAt = &finished
		return
	}
	if err != nil {
		st.Failures++
		st.LastError = err.Error()
		st.LastErrorAt = &finished
		s.log.Warn("background loop failed; it will retry on the next tick", "loop", name, "err", err)
		return
	}
	st.Failures = 0
	st.LastSuccessAt = &finished
}

// runGuarded runs a one-shot background task and catches panics so a bug in a
// warm-up path cannot crash the process.
func (s *Server) runGuarded(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.log.Error("background task panicked", "task", name, "panic", r, "stack", string(debug.Stack()))
				s.bgLoopMu.Lock()
				if st := s.bgLoops[name]; st != nil {
					st.Panics++
					st.Failures++
					st.LastError = fmt.Sprintf("panic: %v", r)
					now := s.opts.Now()
					st.LastErrorAt = &now
				}
				s.bgLoopMu.Unlock()
			}
		}()
		fn()
	}()
}

func (s *Server) backgroundStatusNow() map[string]any {
	s.bgLoopMu.Lock()
	defer s.bgLoopMu.Unlock()
	out := map[string]any{}
	for name, st := range s.bgLoops {
		out[name] = st
	}
	return out
}

// readyReport is the public, non-sensitive readiness answer. Detailed errors
// stay in the log; callers get check names and pass/fail only.
type readyReport struct {
	Status          string            `json:"status"`
	Ready           bool              `json:"ready"`
	Version         string            `json:"version"`
	SchemaVersion   int               `json:"schema_version"`
	SupportedSchema int               `json:"supported_schema_version"`
	Checks          map[string]string `json:"checks"`
	Derivations     map[string]any    `json:"derivations,omitempty"`
}

func (s *Server) readyCheck(ctx context.Context) readyReport {
	report := readyReport{
		Status:          "ok",
		Ready:           true,
		Version:         s.opts.ToolVersion,
		SupportedSchema: schemaCurrentVersion,
		Checks: map[string]string{
			"database":      "ok",
			"schema":        "ok",
			"writable_dirs": "ok",
			"derivations":   "ok",
		},
	}
	fail := func(check, label string) {
		report.Ready = false
		report.Status = "degraded"
		report.Checks[check] = label
	}
	// Liveness is separate; readiness touches storage and derived-state health.
	if err := s.store.DB().PingContext(ctx); err != nil {
		fail("database", "unavailable")
	} else {
		var one int
		if err := s.store.DB().QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
			fail("database", "query_failed")
		}
	}
	if version, err := s.schemaVersion(ctx); err != nil {
		fail("schema", "unreadable")
	} else {
		report.SchemaVersion = version
		if version != schemaCurrentVersion {
			fail("schema", "mismatch")
		}
	}
	if err := s.checkWritableDirs(); err != nil {
		fail("writable_dirs", "not_writable")
		s.log.Warn("readiness writable-dir check failed", "err", err)
	}
	pending, failed, lastErr, derr := s.store.DerivationSummary(ctx)
	if derr != nil {
		fail("derivations", "unreadable")
	} else {
		report.Derivations = map[string]any{"pending": pending, "failed": failed, "last_error": lastErr}
		if failed > 0 {
			fail("derivations", "failed")
		}
	}
	return report
}
