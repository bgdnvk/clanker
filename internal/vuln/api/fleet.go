package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

// Endpoint fleet reporting.
//
// An agent presents a per-agent bearer token; the dashboard presents its own
// session cookie or token. These endpoints are outside dashboard auth on purpose
// (an agent has no browser session) but are never unauthenticated: enroll
// requires the shared enrollment token, everything else requires the agent's own
// credential, and enrollment attempts are rate limited per source address.
const (
	// maxAgentReportBytes bounds an uploaded report. The largest local report
	// seen is a few MB; anything beyond this is not a report.
	maxAgentReportBytes = 32 << 20
	// agentEnrollFailures is how many wrong enrollment tokens one address may
	// try before further attempts are refused.
	agentEnrollFailures = 10
)

// agentFromRequest resolves the bearer token to an enrolled agent.
func (s *Server) agentFromRequest(w http.ResponseWriter, r *http.Request) (fleet.Agent, bool) {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent requests need: Authorization: Bearer <agent token>")
		return fleet.Agent{}, false
	}
	ag, err := s.fleet.Authenticate(r.Context(), strings.TrimSpace(auth[len(prefix):]))
	switch {
	case errors.Is(err, fleet.ErrRevoked):
		writeError(w, http.StatusForbidden, "agent_revoked", "this endpoint was revoked by the operator; enroll again to reconnect")
		return fleet.Agent{}, false
	case errors.Is(err, fleet.ErrNotFound):
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is not valid")
		return fleet.Agent{}, false
	case err != nil:
		s.log.Error("agent lookup failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "store_unavailable", "agent lookup temporarily unavailable")
		return fleet.Agent{}, false
	}
	if !s.acceptAgentProtocol(w, r, ag.Host) {
		return fleet.Agent{}, false
	}
	return ag, true
}

// handleAgentEnroll exchanges the shared enrollment token for a per-agent token.
func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	if !s.acceptAgentProtocol(w, r, "enroll") {
		return
	}
	ip := s.clientIP(r)
	now := s.opts.Now()
	if retryAfter, blocked := s.enrollLimiter.blocked(ip, now); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too_many_attempts", "too many failed enrollment attempts; wait and retry")
		return
	}
	got := strings.TrimSpace(r.Header.Get("X-Guard-Enroll-Token"))
	var body struct {
		Host    string `json:"host"`
		OS      string `json:"os"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if strings.TrimSpace(body.Host) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "host is required")
		return
	}
	proof := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		proof = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	// A host that already has this agent's credential does not need an enrollment token: it is
	// re-attaching an identity it already holds. Requiring one here made every agent upgrade fail
	// with a spent token, which is a dead end for the operator.
	//
	// The field name is the one the agent parses: "agent_token". Returning "token" here left a
	// re-enrolled endpoint holding a credential the server had just rotated, so the install that
	// was supposed to fix the agent failed after the rotation and could not retry with the old key.
	//
	// The shortcut also only applies to a hostname that is already enrolled. A credential is proof
	// of an identity the server already knows; presented for a new hostname it proves nothing, and
	// accepting it there let any caller mint agents without an enrollment token. New hosts fall
	// through to the token path below, which is the only way a new identity is created.
	if proof != "" {
		if enrolled, herr := s.fleet.HostEnrolled(r.Context(), body.Host); herr == nil && enrolled {
			if ag, token, err := s.fleet.Enroll(r.Context(), body.Host, body.OS, body.Version, proof); err == nil {
				s.log.Info("agent re-enrolled with its existing credential", "agent", ag.ID, "host", ag.Host, "remote", ip)
				s.auditAs(r, "agent:"+ag.Host, "agent.enroll", ag.ID, "host="+ag.Host+" version="+ag.Version+" re_enrolled=true")
				writeJSON(w, http.StatusOK, map[string]any{
					"agent_id": ag.ID, "agent_token": token, "host": ag.Host,
					"note": "re-enrolled with the credential already on this endpoint; no enrollment token was used",
				})
				return
			}
		}
	}
	if got == "" {
		s.enrollLimiter.fail(ip, now)
		s.log.Warn("agent enrollment rejected: no enrollment token", "remote", ip)
		writeError(w, http.StatusUnauthorized, "unauthorized",
			"enrollment token is required to enroll a new endpoint; generate one in Settings → Agents")
		return
	}
	if looksLikePlaceholder(got) {
		s.enrollLimiter.fail(ip, now)
		s.log.Warn("agent enrollment rejected: placeholder instead of a token", "remote", ip)
		writeError(w, http.StatusUnauthorized, "unauthorized",
			"that is the placeholder from the install command ("+got+"), not a real token — "+
				"mint one in Settings → Endpoint agents → New enrollment token and use the command it shows")
		return
	}
	// Proof of possession: an already-enrolled hostname can only be re-attached by
	// a caller holding that agent's current credential. Without it the request is
	// refused, so reinstalling elsewhere cannot seize an existing identity.
	// The token is burned before enrollment so a single installer command cannot
	// enroll two endpoints, and a replay of a captured request finds it spent.
	if err := s.fleet.ConsumeEnrollToken(r.Context(), got, body.Host); err != nil {
		s.enrollLimiter.fail(ip, now)
		code := http.StatusUnauthorized
		msg := "enrollment token is missing or wrong"
		switch {
		case errors.Is(err, fleet.ErrEnrollTokenExpired):
			msg = "enrollment token has expired; generate a new one in Settings → Agents"
		case errors.Is(err, fleet.ErrEnrollTokenUsed):
			msg = "enrollment token has already been used; generate a new one"
		case errors.Is(err, fleet.ErrEnrollTokenInvalid):
			code = http.StatusUnauthorized
			// The install command ships with a visible placeholder, and pasting it is the most
			// common way to reach this error. Say which mistake it probably was instead of
			// making the operator compare strings.
			msg = "enrollment token is not valid; generate one in Settings → Agents — if you pasted " +
				"something like <enroll-token>, that is the placeholder from the install command, not a token"
		default:
			code = http.StatusInternalServerError
			msg = err.Error()
		}
		s.log.Warn("agent enrollment rejected", "remote", ip, "reason", err.Error())
		writeError(w, code, "unauthorized", msg)
		return
	}
	ag, token, err := s.fleet.Enroll(r.Context(), body.Host, body.OS, body.Version, proof)
	if err != nil {
		// The token was burned above; hand it back when the failure was not about
		// the token, so the operator can fix the hostname and retry with the same one.
		if releaseErr := s.fleet.ReleaseEnrollToken(r.Context(), got, body.Host); releaseErr != nil {
			s.log.Warn("could not release enrollment token", "err", releaseErr)
		}
	}
	switch {
	case errors.Is(err, fleet.ErrIdentityConflict):
		holder := s.describeHostHolder(r.Context(), body.Host)
		s.log.Warn("agent enrollment refused: hostname already enrolled", "host", body.Host,
			"holder", holder, "remote", ip)
		msg := fmt.Sprintf("this endpoint's hostname %q is already enrolled by %s", body.Host, holder)
		if proof != "" {
			msg += ". The credential this agent presented belongs to a different (likely revoked) identity, " +
				"so it cannot take the hostname back"
		}
		msg += ". Fix it in Settings → Endpoint agents: revoke that agent, create a new enrollment token, " +
			"then run the installer with it — or reinstall using the credential of the agent named above"
		writeError(w, http.StatusConflict, "identity_conflict", msg)
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "enroll_error", err.Error())
		return
	}
	s.enrollLimiter.reset(ip)
	s.log.Info("agent enrolled", "agent", ag.ID, "host", ag.Host, "remote", ip)
	s.auditAs(r, "agent:"+ag.Host, "agent.enroll", ag.ID, "host="+ag.Host+" version="+ag.Version+" re_enrolled=false")
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":    ag.ID,
		"agent_token": token,
		"host":        ag.Host,
	})
}

// handleAgentCheckin records the agent's current state: the telemetry that lets
// the dashboard answer "what is this endpoint doing right now".
func (s *Server) handleAgentCheckin(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.agentFromRequest(w, r)
	if !ok {
		return
	}
	var body struct {
		State     string `json:"state"`
		Phase     string `json:"phase"`
		Percent   int    `json:"percent"`
		Message   string `json:"message"`
		Findings  int    `json:"findings"`
		TaskID    string `json:"task_id"`
		Attempt   int    `json:"attempt"`
		Heartbeat bool   `json:"heartbeat"`
		Probe     bool   `json:"probe"`
		Version   string `json:"version"`
		OS        string `json:"os"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if body.Probe {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !fleet.ValidStates[body.State] {
		writeError(w, http.StatusBadRequest, "invalid_state",
			"state must be one of enrolled, idle, scanning, reporting, error")
		return
	}
	if err := s.fleet.Checkin(r.Context(), ag.ID, fleet.Checkin{
		TaskID: body.TaskID, Attempt: body.Attempt, Heartbeat: body.Heartbeat,
		State: body.State, Phase: body.Phase, Percent: body.Percent,
		Message: body.Message, Findings: body.Findings, Version: body.Version, OS: body.OS,
	}); err != nil {
		s.writeFleetError(w, err)
		return
	}
	if body.TaskID != "" && !body.Heartbeat {
		s.syncAgentTaskJobs(r.Context(), ag.ID, body.TaskID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAgentReport ingests a finished report and stores it exactly like a local
// scan, so remote endpoints appear in every existing screen without special cases.
func (s *Server) handleAgentReport(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.agentFromRequest(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentReportBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "report_too_large",
			fmt.Sprintf("report exceeds the %d byte limit", maxAgentReportBytes))
		return
	}
	// Replay protection. The digest proves these are the bytes that were hashed;
	// the sequence proves this submission is newer than the last one accepted. A
	// retry of the newest submission stays idempotent (same report id), while an
	// older sequence is refused outright.
	sequence, seqErr := submissionSequence(r)
	if seqErr != nil {
		writeError(w, http.StatusBadRequest, "invalid_submission", seqErr.Error())
		return
	}
	if digest := strings.TrimSpace(r.Header.Get("X-Guard-Payload-SHA256")); digest != "" {
		sum := sha256.Sum256(raw)
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(digest)), []byte(hex.EncodeToString(sum[:]))) != 1 {
			s.log.Warn("report digest mismatch", "agent", ag.ID, "remote", s.clientIP(r))
			writeError(w, http.StatusBadRequest, "digest_mismatch", "payload digest does not match the body")
			return
		}
	}

	var rep model.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_report", "body is not a Clanker Guard report: "+err.Error())
		return
	}
	if strings.TrimSpace(rep.ReportID) == "" {
		writeError(w, http.StatusBadRequest, "invalid_report", "report_id is required")
		return
	}
	if strings.TrimSpace(rep.Metadata.Host) == "" {
		writeError(w, http.StatusBadRequest, "invalid_report", "metadata.host is required")
		return
	}
	// A report is attributed to the enrolled identity, not to whatever hostname
	// the document claims: otherwise one enrolled agent could overwrite another
	// endpoint's findings.
	if !strings.EqualFold(strings.TrimSpace(rep.Metadata.Host), ag.Host) {
		writeError(w, http.StatusConflict, "host_mismatch",
			fmt.Sprintf("this agent is enrolled as %q but reported as %q; re-enroll if the hostname changed", ag.Host, rep.Metadata.Host))
		return
	}

	taskID := strings.TrimSpace(r.Header.Get("X-Guard-Task"))
	attempt, _ := strconv.Atoi(r.Header.Get("X-Guard-Attempt"))
	if (taskID != "" && attempt < 1) || (taskID == "" && r.Header.Get("X-Guard-Attempt") != "") {
		writeError(w, http.StatusBadRequest, "invalid_claim", "a task report requires a task id and positive attempt")
		return
	}
	sum := sha256.Sum256(raw)
	if len(rep.Metadata.Errors) > 0 || len(rep.Metadata.IncompleteReasons) > 0 {
		complete := false
		rep.Metadata.Complete = &complete
		if len(rep.Metadata.IncompleteReasons) == 0 {
			rep.Metadata.IncompleteReasons = rep.Metadata.Errors
		}
	}
	finished := s.opts.Now()
	if rep.Metadata.FinishedAt != nil {
		finished = *rep.Metadata.FinishedAt
	}
	started := rep.Metadata.StartedAt
	if started.IsZero() || started.After(finished) {
		started = finished
	}
	// Drop findings that duplicate an OS-owned Python package before anything derives work from
	// them: the queue must not carry a `pip install` instruction for a package apt owns.
	kept, suppressed, reasons := report.FilterSuppressed(rep)
	if suppressed > 0 {
		rep.Findings = kept
		for _, reason := range reasons {
			s.log.Info("finding suppressed as a distribution-managed package", "agent", ag.ID, "reason", reason)
		}
	}
	// Cross-host tamper protection: an endpoint report from agent A may not
	// create or move remediation items on host B. Network reports are multi-target
	// by design and use each finding's explicit target host; every other report
	// must keep finding assets empty or equal to the authenticated host.
	if !strings.EqualFold(strings.TrimSpace(rep.Metadata.Mode), "network") {
		for _, f := range rep.Findings {
			if f.Affected == model.ApplicabilityNotAffected || strings.TrimSpace(f.VulnerabilityID) == "" {
				continue
			}
			if a := strings.TrimSpace(f.Asset); a != "" && !strings.EqualFold(a, ag.Host) {
				s.log.Warn("agent report finding asset mismatch", "agent", ag.ID, "enrolled_host", ag.Host,
					"finding_asset", a, "cve", f.VulnerabilityID)
				writeError(w, http.StatusBadRequest, "asset_mismatch",
					fmt.Sprintf("finding %s names asset %q, which does not match this agent's enrolled host %q",
						f.VulnerabilityID, a, ag.Host))
				return
			}
		}
	}
	rep.Summary = report.Summarize(rep.Findings)
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "could not encode the report")
		return
	}
	rec := model.RunRecord{
		AgentID: ag.ID, TaskID: taskID, Attempt: attempt, Sequence: sequence, Digest: hex.EncodeToString(sum[:]),
		Complete:          rep.Metadata.Complete,
		IncompleteReasons: rep.Metadata.IncompleteReasons,
		Mode:              "agent",
		ToolVersion:       rep.Metadata.ToolVersion,
		ID:                rep.ReportID,
		Host:              ag.Host,
		StartedAt:         started,
		FinishedAt:        finished,
		FindingIDs:        report.FindingFingerprints(rep.Findings),
		FindingScopes:     findingScopeMap(rep.Findings),
		FindingCount:      len(rep.Findings),
		Actionable:        rep.Summary.Actionable,
		KEVCount:          rep.Summary.KEVCount,
	}
	duplicate, last, err := s.acceptReport(r.Context(), rec, payload)
	switch {
	case errors.Is(err, errSequence):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "submission sequence already used", "code": "replay_detected", "last_sequence": last,
		})
		return
	case errors.Is(err, errReceiptConflict):
		writeError(w, http.StatusConflict, "report_id_conflict", "report id already belongs to another submission")
		return
	case errors.Is(err, fleet.ErrStaleAttempt):
		s.writeFleetError(w, err)
		return
	case err != nil:
		s.log.Error("store agent report", "agent", ag.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "store_error", "could not store the report")
		return
	}
	// Derive remediation, Windows diagnostics, trend history and the read model
	// through the durable outbox. A derivation failure leaves the report pending
	// and visible rather than failing an accepted receipt; a duplicate retry
	// repairs it.
	if derr := s.processReportDerivation(context.Background(), rec.ID); derr != nil {
		s.log.Warn("agent report derivation pending repair", "report", rec.ID, "host", rec.Host, "err", derr)
	}
	// A task report updates its job in the receipt transaction; a standalone
	// report creates one with the report id. Sync again for task jobs so a
	// pre-existing row from an older server also receives the final outcome.
	if taskID != "" {
		s.syncAgentTaskJobs(r.Context(), ag.ID, taskID)
	}
	_ = duplicate
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id": rec.ID, "findings": rec.FindingCount, "accepted": true,
		"task_id": rec.TaskID, "attempt": rec.Attempt,
	})
}

// findingScopeMap records the evidence scope for each reported finding so the
// next report's delta can decide whether an absence is meaningful per scope.
func findingScopeMap(findings []model.Finding) map[string]string {
	out := make(map[string]string, len(findings))
	for _, f := range findings {
		if f.Affected == model.ApplicabilityNotAffected {
			continue
		}
		out[model.FindingFingerprint(f)] = string(model.FindingEvidenceScope(f))
	}
	return out
}

// handleAgentRevoke is the operator action that invalidates one endpoint's token.
func (s *Server) handleAgentRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.fleet.Revoke(r.Context(), id); err != nil {
		s.writeFleetError(w, err)
		return
	}
	s.log.Info("agent revoked", "agent", id, "remote", s.clientIP(r))
	s.audit(r, "agent.revoke", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

// handleAgentRemove deletes a revoked agent and its activity. Active
// endpoints are refused; reports stay attributed by host after removal.
func (s *Server) handleAgentRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.fleet.Delete(r.Context(), id); err != nil {
		s.writeFleetError(w, err)
		return
	}
	s.log.Info("agent removed", "agent", id, "remote", s.clientIP(r))
	s.audit(r, "agent.remove", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"removed": id})
}

// handleAgentEvents returns the recent activity of one endpoint.
func (s *Server) handleAgentEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ag, err := s.fleet.Get(r.Context(), id)
	if err != nil {
		s.writeFleetError(w, err)
		return
	}
	events, err := s.fleet.Events(r.Context(), id, 25)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
		return
	}
	tasks, err := s.fleet.Tasks(r.Context(), id, 10)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "agent_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent": agentView(ag, s.opts.Now(), s.presence.online(id), runningTask(tasks)), "events": events, "tasks": tasks,
	})
}

// handleEnrollTokenRotate mints a single-use enrollment token.
//
// There is no permanent shared secret any more: the operator generates a token
// when they actually enroll an endpoint, it expires (default 24h) and it is burned
// on first use. Already-enrolled agents are unaffected — they have their own
// credentials.
func (s *Server) handleEnrollTokenRotate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TTLHours int    `json:"ttl_hours"`
		Label    string `json:"label"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
	}
	ttl := fleet.DefaultEnrollTokenTTL
	ttlCapped := false
	if body.TTLHours > 0 {
		ttl = time.Duration(body.TTLHours) * time.Hour
		if ttl > fleet.DefaultEnrollTokenTTL {
			ttl = fleet.DefaultEnrollTokenTTL
			ttlCapped = true
		}
	}
	token, expires, err := s.fleet.MintEnrollToken(r.Context(), ttl, body.Label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
		return
	}
	s.log.Info("enrollment token minted", "expires", expires.Format(time.RFC3339), "remote", s.clientIP(r))
	s.audit(r, "agent.enroll_token_minted", body.Label, "expires="+expires.Format(time.RFC3339))
	commands := s.enrollCommands(r, token)
	writeJSON(w, http.StatusOK, map[string]any{
		"enroll_token":    token,
		"expires_at":      expires.Format(time.RFC3339),
		"single_use":      true,
		"ttl_capped":      ttlCapped,
		"max_ttl_hours":   int(fleet.DefaultEnrollTokenTTL / time.Hour),
		"history_warning": "The install command contains this single-use token. Shell history and copied commands can retain it; use a fresh token for each endpoint and clear history if needed.",
		"commands":        commands,
		"oneoff_commands": s.enrollCommands(r, token, "--no-service"),
		"keeps_available": true,
	})
}

func (s *Server) writeFleetError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fleet.ErrNotFound):
		writeError(w, http.StatusNotFound, "agent_not_found", "no such agent")
	case errors.Is(err, fleet.ErrNotRevoked):
		writeError(w, http.StatusConflict, "agent_active", "revoke the endpoint before removing it")
	case errors.Is(err, fleet.ErrTaskNotRunning):
		writeError(w, http.StatusConflict, "task_not_running", "this task was not claimed by the endpoint, so it cannot report an outcome")
	case errors.Is(err, fleet.ErrStaleAttempt):
		writeError(w, http.StatusConflict, "stale_attempt", "this outcome is for an earlier attempt of the task; the current attempt is still in progress or was reassigned")
	default:
		writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
	}
}

// agentView is the dashboard projection of an enrolled endpoint.
//
// `online` answers "can this endpoint be asked to do something right now".
//
//   - a held claim request: yes, work is dispatched instantly;
//   - a running scan: yes, it is reporting progress;
//   - anything else: only within a one-minute grace of its last contact, because an
//     endpooint with no watcher cannot be reached at all. Offline therefore means
//     unreachable (network or process), never "has not reported recently".
func agentView(a fleet.Agent, now time.Time, watching bool, scanning bool) map[string]any {
	view := map[string]any{
		"id":             a.ID,
		"host":           a.Host,
		"os":             a.OS,
		"version":        a.Version,
		"state":          a.State,
		"phase":          a.Phase,
		"percent":        a.Percent,
		"message":        a.Message,
		"findings":       a.Findings,
		"last_report_id": a.LastReport,
		"enrolled_at":    a.EnrolledAt.Format(time.RFC3339),
		"revoked":        a.Revoked,
		"watching":       watching,
		"online":         !a.Revoked && (watching || (a.Online(now) && (scanning || a.State == fleet.StateScanning || a.State == fleet.StateReporting))),
	}
	if a.LastSeen != nil {
		view["last_seen"] = a.LastSeen.Format(time.RFC3339)
		view["seconds_since_seen"] = int(now.Sub(*a.LastSeen).Seconds())
	}
	return view
}

// runningTask reports whether the newest task for an endpoint is in flight.
func runningTask(tasks []fleet.Task) bool {
	for _, t := range tasks {
		if t.Status == fleet.TaskRunning {
			return true
		}
	}
	return false
}

// requestBaseURL is the origin the operator reached the dashboard on, so the
// generated install command points at this server rather than a guessed host.
// Forwarded HTTPS is only honored from a trusted proxy (see requestIsHTTPS).
func (s *Server) requestBaseURL(r *http.Request) string {
	host := r.Host
	if host == "" {
		return ""
	}
	scheme := "http"
	if s.requestIsHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + host
}

// ------------------------------------------------------------- task queue ---

// handleAgentQueueScan asks one enrolled endpoint for a scan. The server does not
// connect out: the agent picks the task up at its next check-in, which is the
// only way this can work without an inbound channel to the endpoint.
func (s *Server) handleAgentQueueScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, created, err := s.fleet.QueueScan(r.Context(), id)
	switch {
	case errors.Is(err, fleet.ErrNotFound):
		writeError(w, http.StatusNotFound, "agent_not_found", "no such agent")
		return
	case errors.Is(err, fleet.ErrRevoked):
		writeError(w, http.StatusConflict, "agent_revoked", "this endpoint was revoked; it cannot be asked to scan")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
		return
	}
	status := http.StatusAccepted
	if !created {
		status = http.StatusOK
	}
	// Wake the held claim request, if any: an available endpoint starts the scan
	// now instead of at its next poll.
	if created {
		s.presence.notify(id, task)
	}
	s.log.Info("agent scan queued", "agent", id, "task", task.ID, "already_pending", !created,
		"dispatched_to_watcher", s.presence.online(id), "remote", s.clientIP(r))
	s.audit(r, "agent.scan_requested", id, "task="+task.ID)
	s.syncAgentTaskJobs(r.Context(), id, task.ID)
	writeJSON(w, status, map[string]any{"task": task, "created": created})
}

// handleAgentClaimTask is how an agent asks for work.
//
// The request is *held* open (long poll) while there is nothing to do, and the
// admin queueing a scan answers that held request within milliseconds. That is
// what makes an administrator's scan start immediately, and the held request is
// also what proves the endpoint is reachable — the server still never connects to
// the agent, so no inbound port is opened on the endpoint.
func (s *Server) handleAgentClaimTask(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.agentFromRequest(w, r)
	if !ok {
		return
	}
	wait := claimWaitSeconds(r)
	ctx := r.Context()

	// Register before looking for work: a task queued a microsecond from now must
	// reach this waiter, and one queued just before registration must not be
	// missed by sleeping.
	hold := s.presence.register(ag.ID)
	defer s.presence.cancel(ag.ID, hold)

	// A claim request is contact: the agent is up and asking for work. Recording it
	// keeps "last seen" consistent with the presence that already marks it online.
	// Failure here must not deny work — the token and the task are what matter.
	if err := s.fleet.Touch(ctx, ag.ID); err != nil {
		s.log.Warn("touch agent failed", "agent", ag.ID, "err", err)
	}

	deadline := time.NewTimer(wait)
	defer deadline.Stop()

	for {
		task, err := s.fleet.ClaimTask(ctx, ag.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
			return
		}
		if task != nil {
			s.log.Info("agent claimed task", "agent", ag.ID, "task", task.ID)
			s.syncAgentTaskJobs(ctx, ag.ID, task.ID)
			writeJSON(w, http.StatusOK, map[string]any{"task": task})
			return
		}
		if wait <= 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-ctx.Done():
			// The endpoint went away (process exit, network drop). Presence is
			// dropped by the deferred cancel, so the dashboard stops calling it
			// online immediately.
			return
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-hold.ch:
			// Work arrived: loop and claim it.
		}
	}
}

// claimWaitSeconds bounds how long a claim request may be held. Callers may ask
// for less; the ceiling keeps a stuck request from pinning a connection forever.
func claimWaitSeconds(r *http.Request) time.Duration {
	const maxWait = 30
	raw := strings.TrimSpace(r.URL.Query().Get("wait"))
	if raw == "" {
		return 0 // no wait: claim-and-return, used by older agents
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		return 0
	}
	if secs > maxWait {
		secs = maxWait
	}
	return time.Duration(secs) * time.Second
}

// handleAgentCompleteTask records the outcome so the dashboard can show it.
func (s *Server) handleAgentCompleteTask(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.agentFromRequest(w, r)
	if !ok {
		return
	}
	var body struct {
		TaskID   string `json:"task_id"`
		Attempt  int    `json:"attempt"`
		Status   string `json:"status"`
		Note     string `json:"note"`
		ReportID string `json:"report_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if strings.TrimSpace(body.TaskID) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "task_id is required")
		return
	}
	if body.Status != fleet.TaskDone && body.Status != fleet.TaskFailed {
		writeError(w, http.StatusBadRequest, "invalid_request", "status must be done or failed")
		return
	}
	// A task report commits its outcome atomically. Only an exact retry can
	// acknowledge an existing result. Standalone reports cannot settle a job.
	if body.Status == fleet.TaskDone || body.ReportID != "" {
		var matched bool
		err := s.store.DB().QueryRowContext(r.Context(), `SELECT EXISTS(
			SELECT 1 FROM agent_tasks t JOIN runs r ON r.id = t.report_id
			WHERE t.id = ? AND t.agent_id = ? AND t.attempts = ? AND t.status = ? AND t.report_id = ?)`,
			body.TaskID, ag.ID, body.Attempt, body.Status, body.ReportID).Scan(&matched)
		if err != nil {
			s.writeFleetError(w, err)
			return
		}
		if !matched {
			writeError(w, http.StatusConflict, "report_required", "no accepted report for this task and attempt")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if body.Attempt == 0 {
		body.Attempt = 1 // Legacy failure messages can refer only to the first claim.
	}
	if err := s.fleet.CompleteTaskAttempt(r.Context(), ag.ID, body.TaskID, body.Attempt, body.Status, body.Note, body.ReportID); err != nil {
		s.writeFleetError(w, err)
		return
	}
	s.syncAgentTaskJobs(r.Context(), ag.ID, body.TaskID)
	s.log.Info("agent task completed", "agent", ag.ID, "task", body.TaskID, "status", body.Status)
	w.WriteHeader(http.StatusNoContent)
}

// handleAgentCancelScan withdraws a queued scan request.
func (s *Server) handleAgentCancelScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	n, err := s.fleet.CancelTaskID(r.Context(), id, r.URL.Query().Get("task_id"))
	switch {
	case errors.Is(err, fleet.ErrNotFound):
		writeError(w, http.StatusNotFound, "nothing_queued",
			"no queued scan for this endpoint (a scan already running cannot be cancelled from here)")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
		return
	}
	s.log.Info("queued agent scan cancelled", "agent", id, "remote", s.clientIP(r))
	s.audit(r, "agent.scan_cancelled", id, fmt.Sprintf("cancelled=%d", n))
	s.syncAgentTaskJobs(r.Context(), id, r.URL.Query().Get("task_id"))
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": n})
}

// enrollCommands renders the copy-and-paste installers for this server and token.
// extra is appended to the shell command and translated for PowerShell, so the
// one-off variant (--no-service) stays in sync with the default.
// AgentVersion is the version to advertise for the endpoint agent.
//
// It is not the server's version: the agent is released on its own cadence, and
// using the dashboard version in the install command makes the installer look for
// a release tag that does not exist. The release base normally ends in a tag
// (.../download/v0.1.7), which is the authoritative answer; an explicit
// --agent-version wins over both.
func (s *Server) AgentVersion() string {
	if v := strings.TrimSpace(s.opts.AgentVersion); v != "" {
		return v
	}
	base := strings.TrimRight(s.opts.ReleaseBase, "/")
	if i := strings.LastIndex(base, "/v"); i >= 0 {
		candidate := base[i+2:]
		if candidate != "" && strings.IndexFunc(candidate, func(r rune) bool {
			return !(r >= '0' && r <= '9') && r != '.'
		}) == -1 {
			return candidate
		}
	}
	return s.opts.ToolVersion
}

// enrollCommandTemplate renders the installers with a visible placeholder instead
// of a token, so the dashboard can show the command before one is minted.
func (s *Server) enrollCommandTemplate(r *http.Request) map[string]string {
	return s.enrollCommands(r, "<enroll-token>")
}

func (s *Server) enrollCommands(r *http.Request, enrollToken string, extra ...string) map[string]string {
	base := strings.TrimRight(s.opts.ReleaseBase, "/")
	version := s.AgentVersion()
	serverURL := s.requestBaseURL(r)
	shellExtra, winExtra := "", ""
	// Only the flags the installers actually understand are accepted here, and
	// each has an explicit PowerShell spelling rather than a guessed one.
	winNames := map[string]string{"--no-service": "NoService", "--watch": "Watch"}
	for _, flag := range extra {
		if name, ok := winNames[flag]; ok {
			shellExtra += " " + flag
			winExtra += " -" + name
		}
	}
	args := "--version " + version
	winArgs := "-Version " + version
	if serverURL != "" && enrollToken != "" {
		args += fmt.Sprintf(" --server %s --enroll-token %s", serverURL, enrollToken)
		winArgs += fmt.Sprintf(` -Server "%s" -EnrollToken "%s"`, serverURL, enrollToken)
	}
	return map[string]string{
		"linux": fmt.Sprintf("curl -fsSL %s/install-agent.sh | bash -s -- %s%s", base, args, shellExtra),
		"macos": fmt.Sprintf("curl -fsSL %s/install-agent.sh | bash -s -- %s%s", base, args, shellExtra),
		// Windows: a downloaded .ps1 cannot be run directly on a default desktop install, where
		// the execution policy is Restricted — "& script.ps1" fails with UnauthorizedAccess. The
		// script is fetched to temp, unblocked (needed when the policy is RemoteSigned), and run
		// in a child PowerShell with -ExecutionPolicy Bypass for that one invocation. Nothing is
		// changed on the machine: no policy is set, no file is left executable.
		"windows": fmt.Sprintf(
			`$u='%s/install-agent.ps1'; $p="$env:TEMP\install-agent.ps1"; `+
				`iwr $u -OutFile $p -UseBasicParsing; Unblock-File $p; `+
				`powershell -NoProfile -ExecutionPolicy Bypass -File $p %s%s`,
			base, winArgs, winExtra),
	}
}

// submissionSequence parses the replay-protection sequence. Absent means a legacy
// client (accepted, and the gateway logs nothing); present must be a positive
// integer, so a malformed header cannot silently disable the check.
func submissionSequence(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.Header.Get("X-Guard-Sequence"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("X-Guard-Sequence must be a positive integer")
	}
	return n, nil
}

// looksLikePlaceholder reports whether an enrollment token is the literal example from the
// install instructions. Catching it here turns a bare "invalid token" into a sentence that names
// the mistake, which is the difference between a five-minute fix and a support thread.
func looksLikePlaceholder(token string) bool {
	t := strings.ToLower(strings.TrimSpace(token))
	if t == "" {
		return false
	}
	if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") {
		return true
	}
	for _, marker := range []string{"enroll-token", "your-token", "insert-token", "paste-token", "changeme"} {
		if t == marker || t == "<"+marker+">" {
			return true
		}
	}
	return false
}

// describeHostHolder names the active agent that owns a hostname, so an operator has something to
// search for instead of "another agent".
func (s *Server) describeHostHolder(ctx context.Context, host string) string {
	if s.fleet == nil {
		return "another agent"
	}
	agents, err := s.fleet.List(ctx)
	if err != nil {
		return "another agent"
	}
	for _, a := range agents {
		if !strings.EqualFold(a.Host, host) || a.Revoked {
			continue
		}
		last := "never heard from"
		if a.LastSeen != nil && !a.LastSeen.IsZero() {
			last = "last seen " + a.LastSeen.UTC().Format(time.RFC3339)
		}
		return fmt.Sprintf("%s (agent %s, running %s, %s)", a.Host, a.ID,
			firstNonEmpty(a.Version, "unknown version"), last)
	}
	return "another agent"
}

// handleAgentTaskRequeue is how a restarted agent says "my previous process
// was interrupted": its own unfinished scans go back to the queue immediately
// instead of waiting out the lease.
func (s *Server) handleAgentTaskRequeue(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.agentFromRequest(w, r)
	if !ok {
		return
	}
	n, err := s.fleet.RequeueInterrupted(r.Context(), ag.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
		return
	}
	s.log.Info("agent requeued interrupted work", "agent", ag.ID, "tasks", n, "remote", s.clientIP(r))
	s.syncAgentTaskJobs(r.Context(), ag.ID, "")
	writeJSON(w, http.StatusOK, map[string]any{"requeued": n})
}

// releaseArtifactName bounds the mirror path parameters: only names that
// could belong to a real release reach the upstream fetch.
var releaseArtifactName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)

// handleAgentArtifactDownload mirrors one release artifact from the pinned
// origin to an enrolled agent. Endpoint networks sometimes get their GitHub
// downloads blocked at the edge (HTTP 618); the server's own connection is
// not affected, so it fetches on the agent's behalf. The agent verifies the
// manifest signature and the SHA-256 itself, so the mirror can carry
// integrity, never authority.
func (s *Server) handleAgentArtifactDownload(w http.ResponseWriter, r *http.Request) {
	// Release assets are public artifacts (anyone can fetch them from the
	// pinned GitHub origin), so the mirror is public too: installers need it
	// before enrollment exists, and pre-mirror agent builds have no other
	// path when the origin is edge-blocked. Path validation keeps this from
	// becoming a general-purpose proxy.
	version := r.PathValue("version")
	asset := r.PathValue("asset")
	if !releaseArtifactName.MatchString(version) || !releaseArtifactName.MatchString(asset) {
		writeError(w, http.StatusBadRequest, "invalid_artifact", "artifact or version name is not a release name")
		return
	}
	base := strings.TrimRight(s.opts.ReleaseBase, "/")
	if base == "" {
		writeError(w, http.StatusServiceUnavailable, "no_release_base", "this server has no release origin configured")
		return
	}
	// The configured base may already include .../releases/download/vX.Y.Z
	// (that is what installers consume). Derive the origin root so the
	// mirror never doubles the path.
	if i := strings.Index(base, "/releases/download/"); i >= 0 {
		base = base[:i] + "/releases"
	}
	upstream := fmt.Sprintf("%s/download/%s/%s", base, version, asset)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream, nil) // #nosec G704 -- upstream origin is the operator-configured ReleaseBase; path components are bounded by releaseArtifactName
	if err != nil {
		writeError(w, http.StatusInternalServerError, "mirror_error", err.Error())
		return
	}
	req.Header.Set("User-Agent", "clanker-guard-server/artifact-mirror")
	res, err := http.DefaultClient.Do(req) // #nosec G704 -- request URL is fixed by the configured release origin and validated path components
	if err != nil {
		writeError(w, http.StatusBadGateway, "mirror_error", "could not reach the release origin: "+err.Error())
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, "mirror_error", fmt.Sprintf("release origin returned HTTP %d", res.StatusCode))
		return
	}
	s.log.Info("release artifact mirrored", "asset", asset, "version", version, "remote", s.clientIP(r))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", res.Header.Get("Content-Length"))
	_, _ = io.Copy(w, res.Body)
}
