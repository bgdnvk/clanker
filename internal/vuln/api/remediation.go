package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

// Remediation orchestration (Milestone 1): ownership → routing → work items.
//
// Findings remain immutable evidence. Everything an operator changes about "who
// fixes this and by when" lives in remediation items, so a closed item never rewrites
// what a scan reported.

// currentPolicy reads the configurable SLA/routing policy from settings.
func (s *Server) currentPolicy(r *http.Request) remediate.Policy {
	// r may be nil: background jobs ask for the policy without a request in hand.
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	vals, err := s.store.Settings(ctx)
	if err != nil {
		s.log.Warn("read remediation policy", "err", err)
		return remediate.DefaultPolicy()
	}
	return remediate.PolicyFromSettings(vals)
}

// reconcileReport folds a finished assessment into remediation work. Called
// from tests and legacy in-memory paths; derivation errors are logged and the
// durable outbox keeps the report pending for repair.
func (s *Server) reconcileReport(rep model.Report) (reopened, remediated int) {
	r, m, err := s.deriveReport(context.Background(), rep, trends.SourceScan)
	if err != nil {
		s.log.Warn("derive report state", "report", rep.ReportID, "host", rep.Metadata.Host, "err", err)
	}
	return r, m
}

// deriveReport performs all derived-state updates for one report and returns
// any error instead of swallowing it, so the report_derivations outbox can
// retry idempotently and surface persistent failures. Every step is idempotent:
// Reconcile keys work by stable finding id, absence moves skip pending items,
// snapshot Record dedupes by (asset, scan_id), and read-model projection is
// replace-by-host.
func (s *Server) deriveReport(ctx context.Context, rep model.Report, snapshotSource string) (reopened, remediated int, err error) {
	// Historical endpoint reports were stored before host binding was enforced
	// and some carry an application/package name in finding.asset. Reclassify
	// those findings to the report host during derivation (never to another
	// host); new cross-host uploads are still rejected at ingestion, and
	// direct remediation calls remain strict. Network reports keep their
	// explicit per-target asset principal.
	if reclass, n := reclassifyEndpointFindingAssets(rep); n > 0 {
		s.log.Warn("reclassified historical finding assets to report host", "report", rep.ReportID,
			"host", rep.Metadata.Host, "count", n)
		rep = reclass
	}
	policy := remediate.PolicyFromSettings(s.mustSettings())
	// Absence reconciliation is restricted to the report host. A report (or a
	// finding inside it) must never move another asset's work items toward
	// resolution; network reports cover several targets and explicitly skip
	// absence reconciliation because a missing target in one scope is not proof
	// that an unrelated host's finding was fixed.
	mode := strings.ToLower(strings.TrimSpace(rep.Metadata.Mode))
	host := strings.TrimSpace(rep.Metadata.Host)
	var absenceAssets []string
	if mode != "network" && host != "" {
		absenceAssets = []string{host}
	}
	// Findings, absences and the report ordering watermark commit together in one
	// transaction; an older report is skipped rather than overwriting newer state.
	created, updated, reopened, moved, rerr := s.remediate.ReconcileReport(ctx, rep, absenceAssets, policy)
	if rerr != nil {
		return 0, 0, fmt.Errorf("reconcile remediation work: %w", rerr)
	}
	if created+updated+reopened > 0 {
		s.log.Info("remediation reconciled", "report", rep.ReportID, "created", created,
			"updated", updated, "reopened", reopened)
	}
	// A finding that disappeared from a complete assessment is "applied and
	// awaiting independent verification" — the only evidence a rescan can
	// provide. Completeness is decided per evidence scope: a Windows Update
	// gap must not block an application resolution, and an incomplete scope
	// must never move its own findings toward resolution. Legacy reports
	// without scoped metadata keep the whole-report verdict.
	if !rep.Metadata.AllScopesComplete() {
		s.log.Info("remediation absences limited to complete evidence scopes", "report", rep.ReportID)
	}
	if len(moved) > 0 {
		s.log.Info("remediation moved to pending verification", "report", rep.ReportID, "items", len(moved))
	}
	remediated = len(moved)
	if rep.WindowsDiagnostics != nil {
		if werr := s.store.UpdateReportWindowsDiagnostics(ctx, rep.ReportID, reopened, remediated); werr != nil {
			return reopened, remediated, fmt.Errorf("update Windows diagnostics counts: %w", werr)
		}
		if reopened > 0 || remediated > 0 {
			rep.WindowsDiagnostics.Reopened = reopened
			rep.WindowsDiagnostics.Remediated = remediated
		}
		s.log.Info("windows assessment reconciled", "report", rep.ReportID, "host", rep.Metadata.Host,
			"build", rep.WindowsDiagnostics.FullBuild, "ubr", rep.WindowsDiagnostics.UBR,
			"cves_evaluated", rep.WindowsDiagnostics.CVEsEvaluated,
			"cves_excluded", rep.WindowsDiagnostics.CVEsExcluded,
			"confirmed_vulnerable", rep.WindowsDiagnostics.ConfirmedVulnerable,
			"reopened", reopened, "remediated", remediated)
	}
	// Only after remediation reconciliation has succeeded does a complete report
	// become an immutable historical trend snapshot. Incomplete/failed reports
	// are skipped by FromReport.
	if terr := s.recordVulnerabilitySnapshot(ctx, rep, reopened, snapshotSource); terr != nil {
		return reopened, remediated, fmt.Errorf("record vulnerability trend snapshot: %w", terr)
	}
	// Refresh the materialized read model before the upload/scan response is
	// sent. If projection fails, the pending row remains and read handlers
	// surface a read_model_lag error rather than serving stale zeros.
	if merr := s.ensureReadModel(ctx); merr != nil {
		return reopened, remediated, fmt.Errorf("refresh read model: %w", merr)
	}
	return reopened, remediated, nil
}

// reclassifyEndpointFindingAssets makes a copy of an endpoint/SBOM report with
// any mismatched finding.asset set to the report host. It returns the count of
// reclassified findings; network reports are left untouched.
func reclassifyEndpointFindingAssets(rep model.Report) (model.Report, int) {
	mode := strings.ToLower(strings.TrimSpace(rep.Metadata.Mode))
	host := strings.TrimSpace(rep.Metadata.Host)
	if mode == "network" || host == "" {
		return rep, 0
	}
	changed := 0
	var findings []model.Finding
	for i, f := range rep.Findings {
		if a := strings.TrimSpace(f.Asset); a != "" && !strings.EqualFold(a, host) {
			if findings == nil {
				findings = append([]model.Finding(nil), rep.Findings...)
			}
			findings[i].Asset = host
			changed++
		}
	}
	if changed == 0 {
		return rep, 0
	}
	rep.Findings = findings
	return rep, changed
}

// backfillRemediation reconciles the newest stored report per host once at startup.
//
// Without it a dashboard upgraded to this build shows an empty remediation queue
// until the next scan, which reads as "nothing to do" rather than "not yet derived".
func (s *Server) backfillRemediation() {
	ctx := context.Background()
	runs, err := s.store.LatestRunsPerHost(ctx)
	if err != nil {
		s.log.Warn("backfill remediation", "err", err)
		return
	}
	policy := remediate.PolicyFromSettings(s.mustSettings())
	hosts, created, updated := 0, 0, 0
	for _, run := range runs {
		hosts++
		payload, err := s.store.ReportByID(ctx, run.ID)
		if err != nil {
			continue
		}
		var rep model.Report
		if err := json.Unmarshal(payload, &rep); err != nil {
			continue
		}
		c, u, _, err := s.remediate.Reconcile(rep, policy)
		if err != nil {
			s.log.Warn("backfill remediation", "host", run.Host, "err", err)
			continue
		}
		created += c
		updated += u
	}
	if hosts > 0 {
		s.log.Info("remediation backfilled from stored assessments", "hosts", hosts, "created", created, "updated", updated)
	}
}

// mustSettings returns the settings map, or an empty one when the store cannot be
// read: a remediation reconcile must never fail an assessment that already succeeded.
func (s *Server) mustSettings() map[string]string {
	vals, err := s.store.Settings(context.Background())
	if err != nil {
		s.log.Warn("read settings", "err", err)
		return map[string]string{}
	}
	return vals
}

// handleOwnershipList returns the ownership inventory: each asset with its record (if
// any) and how much work is waiting on it. ?triage=true keeps only assets that still
// have unowned work, which is the queue that needs a human decision.
func (s *Server) handleOwnershipList(w http.ResponseWriter, r *http.Request) {
	triage := strings.EqualFold(r.URL.Query().Get("triage"), "true")
	rows, err := s.remediate.AssetOverview(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ownership_error", err.Error())
		return
	}
	if triage {
		kept := rows[:0]
		for _, row := range rows {
			if row.Triaged {
				kept = append(kept, row)
			}
		}
		rows = kept
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows, "total": len(rows)})
}

// handleOwnershipBulk records responsibility for many assets in one action.
//
// Assigning assets one at a time is what makes triage queues stay unowned, so this
// exists to make the right action the easy one. It is deliberately bounded and
// all-or-nothing per asset: a bad name is reported, never silently dropped.
func (s *Server) handleOwnershipBulk(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Assets      []string `json:"assets"`
		Team        string   `json:"team"`
		Owner       string   `json:"owner"`
		Exposure    string   `json:"exposure"`
		Environment string   `json:"environment"`
		Criticality string   `json:"criticality"`
		Contact     string   `json:"contact"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	team := strings.TrimSpace(body.Team)
	if team == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "a team is required: unowned work belongs in triage, not in a bulk assignment")
		return
	}
	assets := make([]string, 0, len(body.Assets))
	seen := map[string]bool{}
	for _, raw := range body.Assets {
		a := strings.TrimSpace(raw)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		assets = append(assets, a)
	}
	if len(assets) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "no assets were given")
		return
	}
	if len(assets) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_request", "at most 200 assets can be assigned at once")
		return
	}

	updated := make([]string, 0, len(assets))
	failed := map[string]string{}
	for _, asset := range assets {
		own, err := s.remediate.Ownership(asset)
		if err != nil {
			failed[asset] = err.Error()
			continue
		}
		own.Asset = asset
		own.Team = team
		// Bulk assignment is a merge: optional fields only overwrite when
		// supplied, preserving access/service/maintenance metadata.
		if v := strings.TrimSpace(body.Owner); v != "" {
			own.Owner = v
		}
		if v := strings.TrimSpace(body.Exposure); v != "" {
			own.Exposure = v
		}
		if v := strings.TrimSpace(body.Environment); v != "" {
			own.Environment = v
		}
		if v := strings.TrimSpace(body.Criticality); v != "" {
			own.Criticality = v
		}
		if v := strings.TrimSpace(body.Contact); v != "" {
			own.Contact = v
		}
		own.Source = "manual"
		_, err = s.remediate.SetOwnership(r.Context(), own)
		if err != nil {
			failed[asset] = err.Error()
			continue
		}
		updated = append(updated, asset)
	}
	s.audit(r, "ownership.bulk", team, fmt.Sprintf("assets=%s", strings.Join(updated, ",")))
	s.log.Info("asset ownership assigned in bulk", "team", team, "assets", len(updated),
		"failed", len(failed), "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"updated": updated,
		"failed":  failed,
		"total":   len(updated),
	})
}

// handleOwnershipGet returns one asset's ownership (or the triage placeholder).
func (s *Server) handleOwnershipGet(w http.ResponseWriter, r *http.Request) {
	own, err := s.remediate.Ownership(r.PathValue("host"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ownership_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, own)
}

// handleOwnershipPut records responsibility for an asset.
//
// The request is a merge patch: omitted fields keep their stored values, while
// an explicitly supplied empty string clears that field. The dashboard sends
// the full record, and older/partial clients cannot silently erase SSH,
// runbook, service, mechanism or maintenance-window data.
func (s *Server) handleOwnershipPut(w http.ResponseWriter, r *http.Request) {
	var p struct {
		Team              *string `json:"team"`
		Owner             *string `json:"owner"`
		Service           *string `json:"service"`
		Environment       *string `json:"environment"`
		Criticality       *string `json:"criticality"`
		Exposure          *string `json:"exposure"`
		Contact           *string `json:"contact"`
		Mechanism         *string `json:"mechanism"`
		MaintenanceWindow *string `json:"maintenance_window"`
		SSHUser           *string `json:"ssh_user"`
		SSHPort           *int    `json:"ssh_port"`
		SSHHost           *string `json:"ssh_host"`
		SSHJump           *string `json:"ssh_jump"`
		RunbookURL        *string `json:"runbook_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	host := r.PathValue("host")
	existing, err := s.remediate.Ownership(host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ownership_error", err.Error())
		return
	}
	apply := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	apply(&existing.Team, p.Team)
	apply(&existing.Owner, p.Owner)
	apply(&existing.Service, p.Service)
	apply(&existing.Environment, p.Environment)
	apply(&existing.Criticality, p.Criticality)
	apply(&existing.Exposure, p.Exposure)
	apply(&existing.Contact, p.Contact)
	apply(&existing.Mechanism, p.Mechanism)
	apply(&existing.MaintenanceWindow, p.MaintenanceWindow)
	apply(&existing.SSHUser, p.SSHUser)
	apply(&existing.SSHHost, p.SSHHost)
	apply(&existing.SSHJump, p.SSHJump)
	apply(&existing.RunbookURL, p.RunbookURL)
	if p.SSHPort != nil {
		existing.SSHPort = *p.SSHPort
	}
	existing.Asset = host
	existing.Source = "manual"
	if err := validateAccess(existing); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_access", err.Error())
		return
	}
	own, err := s.remediate.SetOwnership(r.Context(), existing)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ownership_error", err.Error())
		return
	}
	s.audit(r, "ownership.set", own.Asset,
		fmt.Sprintf("team=%q owner=%q exposure=%q status=%s", own.Team, own.Owner, own.Exposure, own.Status))
	s.log.Info("asset ownership recorded", "asset", own.Asset, "team", own.Team, "status", own.Status, "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, own)
}

// remediationView is a work item plus the one derived fact a client cannot compute
// without a clock: whether it is past its deadline.
type remediationView struct {
	remediate.Item
	Overdue bool `json:"overdue"`
}

// handleRemediationList lists work items with the dashboard's filters.
func (s *Server) handleRemediationList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := remediate.Filter{
		Team:        strings.TrimSpace(q.Get("team")),
		Owner:       strings.TrimSpace(q.Get("owner")),
		Asset:       strings.TrimSpace(q.Get("asset")),
		Severity:    strings.TrimSpace(q.Get("severity")),
		State:       strings.TrimSpace(q.Get("state")),
		Environment: strings.TrimSpace(q.Get("environment")),
		Overdue:     strings.EqualFold(q.Get("overdue"), "true"),
	}
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			f.Limit = n
		}
	}
	items, err := s.remediate.List(r.Context(), f, s.currentPolicy(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	now := s.opts.Now()
	type row struct {
		remediate.Item
		Overdue bool `json:"overdue"`
	}
	out := make([]row, 0, len(items))
	for _, item := range items {
		out = append(out, row{Item: item, Overdue: item.Overdue(now)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": len(out)})
}

// handleRemediationGroups folds findings into remediation units.
func (s *Server) handleRemediationGroups(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := remediate.Filter{
		Team: strings.TrimSpace(q.Get("team")), State: strings.TrimSpace(q.Get("state")),
		Owner: strings.TrimSpace(q.Get("owner")), Asset: strings.TrimSpace(q.Get("asset")),
		Overdue: q.Get("overdue") == "true" || q.Get("overdue") == "1",
	}
	groups, err := s.remediate.GroupsFiltered(r.Context(), filter, s.currentPolicy(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	items := 0
	for _, g := range groups {
		items += g.Items
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": groups, "total": len(groups), "findings": items})
}

// handleRemediationSummary serves the dashboard counts, computed in SQL.
func (s *Server) handleRemediationSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.remediate.Summary(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	teams, _ := s.remediate.TeamsInUse(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":   sum,
		"teams":     teams,
		"generated": s.opts.Now().Format(time.RFC3339),
		"policy":    s.currentPolicy(r),
		// Nothing can be executed yet: the agent has no remediation action, and the
		// dashboard says so rather than offering a button that cannot work.
		"automation": map[string]any{"enabled": false, "reason": "automated remediation is not implemented in this build"},
	})
}

// handleRemediationGet returns one work item.
func (s *Server) handleRemediationGet(w http.ResponseWriter, r *http.Request) {
	item, err := s.remediate.Get(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, remediate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such remediation item")
			return
		}
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": item, "overdue": item.Overdue(s.opts.Now())})
}

// handleRemediationPatch assigns ownership or moves the workflow state.
func (s *Server) handleRemediationPatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Team  *string `json:"team"`
		Owner *string `json:"owner"`
		State *string `json:"state"`
		Notes *string `json:"notes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	patch := remediate.Patch{Team: body.Team, Owner: body.Owner, Notes: body.Notes}
	if body.State != nil {
		state, err := remediate.ValidateState(*body.State)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_state", err.Error())
			return
		}
		patch.State = &state
	}
	item, err := s.remediate.Update(r.Context(), r.PathValue("id"), patch)
	if err != nil {
		if errors.Is(err, remediate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such remediation item")
			return
		}
		// A refused transition is a client error, not a server fault.
		writeError(w, http.StatusConflict, "invalid_transition", err.Error())
		return
	}
	var changes []string
	if body.Team != nil {
		changes = append(changes, fmt.Sprintf("team=%q", item.Team))
	}
	if body.Owner != nil {
		changes = append(changes, fmt.Sprintf("owner=%q", item.Owner))
	}
	if body.State != nil {
		changes = append(changes, fmt.Sprintf("state=%s", item.State))
	}
	s.audit(r, "remediation.update", item.ID, strings.Join(changes, " "))
	s.log.Info("remediation item updated", "id", item.ID, "state", item.State, "team", item.Team, "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

// handleRemediationVerify marks an item resolved from a later assessment.
//
// The assessment is the evidence, so it is checked rather than taken on trust: the report
// must exist, cover this asset, be newer than the last time the finding was seen, and no
// longer contain it. Without those checks "resolved" is a string the caller made up, and
// the whole point of the workflow — that closure means something — evaporates.
func (s *Server) handleRemediationVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ReportID string `json:"report_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	item, err := s.remediate.Get(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, remediate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such remediation item")
			return
		}
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	reportID := strings.TrimSpace(body.ReportID)
	if reportID == "" {
		// Convenience without slack: "the latest assessment for this asset" still has to
		// satisfy every check below.
		rec, _, err := s.store.LatestReportFor(r.Context(), item.Asset)
		if err != nil {
			writeError(w, http.StatusConflict, "verification_report_missing",
				"name an assessment that no longer reports this finding; none is stored for "+item.Asset)
			return
		}
		reportID = rec.ID
	}
	rec, rep, err := s.store.AssessmentByID(r.Context(), reportID)
	if err != nil {
		writeError(w, http.StatusConflict, "verification_report_missing",
			fmt.Sprintf("no stored assessment with id %q: verification needs a report that exists", reportID))
		return
	}
	if !strings.EqualFold(strings.TrimSpace(rep.Metadata.Host), strings.TrimSpace(item.Asset)) {
		writeError(w, http.StatusConflict, "verification_wrong_asset",
			fmt.Sprintf("assessment %s covers %s, not %s", rec.ID, rep.Metadata.Host, item.Asset))
		return
	}
	for _, f := range rep.Findings {
		if remediate.SameLogicalFinding(*item, item.Asset, f) {
			writeError(w, http.StatusConflict, "verification_still_present",
				fmt.Sprintf("assessment %s still reports this finding, so it is not resolved", rec.ID))
			return
		}
	}
	// "Newer" is measured report-to-report, not against the server clock: the agent stamps
	// its own finished_at, and comparing that to server time would fail every scan from a
	// host whose clock runs slightly behind — a false accusation of stale evidence.
	finished := rec.FinishedAt
	if finished.IsZero() {
		finished = rep.Metadata.StartedAt
	}
	switch prevRec, _, prevErr := s.store.AssessmentByID(r.Context(), item.ReportID); {
	case prevErr == nil:
		prevFinished := prevRec.FinishedAt
		if prevFinished.IsZero() {
			prevFinished = finished.Add(-time.Second)
		}
		if !finished.After(prevFinished) {
			writeError(w, http.StatusConflict, "verification_report_older",
				fmt.Sprintf("assessment %s finished %s, not after the assessment that reported this finding (%s, %s); run a new scan",
					rec.ID, finished.UTC().Format(time.RFC3339), prevRec.ID, prevFinished.UTC().Format(time.RFC3339)))
			return
		}
	default:
		// The reporting assessment is no longer stored (pruned or imported): the only
		// defensible check left is that this is the newest assessment we hold for the asset.
		latest, _, err := s.store.LatestReportFor(r.Context(), item.Asset)
		if err != nil || latest.ID != rec.ID {
			writeError(w, http.StatusConflict, "verification_report_older",
				fmt.Sprintf("assessment %s is not the newest stored assessment for %s; run a new scan",
					rec.ID, item.Asset))
			return
		}
	}
	// Verification needs an assessment that covered the evidence this item
	// depends on. A scoped report may be incomplete as a whole and still
	// support this item's conclusion (or be complete overall and miss this
	// scope); choose the item's scope and ask the report for its verdict.
	if _, vrep, verr := s.store.AssessmentByID(r.Context(), rec.ID); verr != nil {
		writeError(w, http.StatusConflict, "verification_report_unreadable", verr.Error())
		return
	} else {
		scope := model.EvidenceScope(item.EvidenceScope)
		if scope == "" || scope == model.EvidenceScopeUnknown {
			scope = model.EvidenceScopeFromItem(item.Ecosystem, item.Category)
		}
		if ok, reasons := vrep.Metadata.ScopeVerdict(scope); !ok {
			detail := "the assessment that would verify this fix does not declare complete " + string(scope) + " evidence; run a complete scan"
			if len(reasons) > 0 {
				detail += " (" + strings.Join(reasons, "; ") + ")"
			}
			writeError(w, http.StatusConflict, "verification_report_incomplete", detail)
			return
		}
	}
	updated, err := s.remediate.MarkVerified(r.Context(), item.ID, rec.ID)
	if err != nil {
		if errors.Is(err, remediate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such remediation item")
			return
		}
		writeError(w, http.StatusConflict, "not_verifiable", err.Error())
		return
	}
	s.audit(r, "remediation.verify", updated.ID,
		fmt.Sprintf("resolved by assessment %s (asset %s, %s)", rec.ID, updated.Asset, updated.VulnerabilityID))
	s.log.Info("remediation verified", "id", updated.ID, "report", rec.ID,
		"run_finished", finished.UTC().Format(time.RFC3339), "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"item": updated})
}

// handleRemediationAccept records a time-boxed risk acceptance.
//
// Accepting risk is a decision with an owner and a review date, not a state you can drop an
// item into. The finding stays visible (the summary counts accepted risk separately) and
// comes back when the date passes.
func (s *Server) handleRemediationAccept(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
		Days   int    `json:"days"`
		Until  string `json:"until"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	until := s.opts.Now().UTC().Truncate(24 * time.Hour)
	switch {
	case strings.TrimSpace(body.Until) != "":
		parsed, err := time.Parse("2006-01-02", strings.TrimSpace(body.Until))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "until must be a date (YYYY-MM-DD)")
			return
		}
		until = parsed
	case body.Days > 0:
		if body.Days > 365 {
			writeError(w, http.StatusBadRequest, "invalid_request", "an acceptance cannot run longer than 365 days")
			return
		}
		until = until.AddDate(0, 0, body.Days)
	default:
		writeError(w, http.StatusBadRequest, "invalid_request",
			"choose a review date: an accepted risk without an expiry is a forgotten finding")
		return
	}
	item, err := s.remediate.AcceptRisk(r.Context(), r.PathValue("id"), body.Reason, s.actorName(r), until)
	if err != nil {
		if errors.Is(err, remediate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such remediation item")
			return
		}
		writeError(w, http.StatusConflict, "invalid_acceptance", err.Error())
		return
	}
	s.audit(r, "remediation.accept", item.ID,
		fmt.Sprintf("reason=%q until=%s vuln=%s asset=%s", item.AcceptReason,
			until.UTC().Format("2006-01-02"), item.VulnerabilityID, item.Asset))
	s.log.Info("risk accepted", "id", item.ID, "until", until.Format("2006-01-02"),
		"by", item.AcceptedBy, "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

// handleRemediationPolicy reads or writes the SLA and routing policy.
func (s *Server) handleRemediationPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.currentPolicy(r))
		return
	}
	var policy remediate.Policy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&policy); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	encoded, err := remediate.EncodePolicy(policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	if err := s.store.SetSetting(r.Context(), "remediation.policy", encoded); err != nil {
		writeError(w, http.StatusInternalServerError, "settings_error", err.Error())
		return
	}
	s.log.Info("remediation policy updated", "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, policy)
}

// validateAccess keeps the ownership record to references.
//
// The connection fields end up in a ticket that a developer pastes into a shell, so they are
// restricted to characters that are valid in a hostname or username; anything else is refused
// rather than escaped. Passwords and keys are refused outright — this table is not a secret
// store, and a "password" field here would be a breach waiting for a backup.
func validateAccess(o remediate.Ownership) error {
	check := func(label, value string, max int) error {
		v := strings.TrimSpace(value)
		if v == "" {
			return nil
		}
		if len(v) > max {
			return fmt.Errorf("%s is too long (max %d characters)", label, max)
		}
		for _, r := range v {
			if r <= 0x20 || r == 0x7f || strings.ContainsRune("'\"`;$|&<>()", r) {
				return fmt.Errorf("%s contains characters that are not valid in a hostname or user name", label)
			}
		}
		return nil
	}
	if err := check("ssh_user", o.SSHUser, 64); err != nil {
		return err
	}
	if err := check("ssh_host", o.SSHHost, 255); err != nil {
		return err
	}
	if err := check("ssh_jump", o.SSHJump, 255); err != nil {
		return err
	}
	if o.SSHPort != 0 && (o.SSHPort < 1 || o.SSHPort > 65535) {
		return errors.New("ssh_port must be between 1 and 65535 (0 means the default)")
	}
	if v := strings.TrimSpace(o.RunbookURL); v != "" {
		if !strings.HasPrefix(v, "https://") && !strings.HasPrefix(v, "http://") {
			return errors.New("runbook_url must be an http(s) URL")
		}
		if len(v) > 500 {
			return errors.New("runbook_url is too long")
		}
	}
	for _, sensitive := range []string{o.SSHUser, o.SSHHost, o.SSHJump} {
		lower := strings.ToLower(sensitive)
		if strings.HasPrefix(lower, "password=") || strings.HasPrefix(lower, "passwd=") || strings.Contains(lower, "private_key") {
			return errors.New("access fields must not contain credentials; store a reference to the secret, not the secret")
		}
	}
	return nil
}

// handleRemediationGroupAction applies one decision to every open finding behind one upgrade.
//
// The queue is per finding, but the decision ("I am taking this", "we accept this risk") is almost
// always per upgrade: 1,067 CVEs on one missing KB share one owner and one deadline. Doing it one
// row at a time is the reason nobody does it at all.
// remediationItemsForGroup selects the items a group action/ticket targets.
// Explicit item_ids are preferred so a group that merged multiple fixed
// versions (desktop applications) acts on exactly the rows the operator saw.
func (s *Server) remediationItemsForGroup(ctx context.Context, asset, product, fixed string, itemIDs []string) ([]remediate.Item, error) {
	if len(itemIDs) > 0 {
		var out []remediate.Item
		seen := map[string]bool{}
		for _, id := range itemIDs {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			item, err := s.remediate.Get(id)
			if err != nil {
				if errors.Is(err, remediate.ErrNotFound) {
					continue
				}
				return nil, err
			}
			if asset != "" && !strings.EqualFold(item.Asset, asset) {
				continue
			}
			if terminalRemediationState(item.State) {
				continue
			}
			out = append(out, *item)
		}
		return out, nil
	}
	items, err := s.remediate.List(ctx, remediate.Filter{Asset: asset}, s.currentPolicy(nil))
	if err != nil {
		return nil, err
	}
	var out []remediate.Item
	for _, it := range items {
		if it.FixedVersion != fixed || !strings.EqualFold(it.Product, product) {
			continue
		}
		if terminalRemediationState(it.State) {
			continue
		}
		out = append(out, it)
	}
	return out, nil
}

func terminalRemediationState(st remediate.State) bool {
	return st == remediate.StateResolved || st == remediate.StateRiskAccepted || st == remediate.StateFalsePositive
}

func (s *Server) handleRemediationGroupAction(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Asset   string   `json:"asset"`
		Product string   `json:"product"`
		Fixed   string   `json:"fixed_version"`
		ItemIDs []string `json:"item_ids"`
		Action  string   `json:"action"` // claim | accept
		Reason  string   `json:"reason"`
		Days    int      `json:"days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if strings.TrimSpace(body.Asset) == "" || (strings.TrimSpace(body.Fixed) == "" && len(body.ItemIDs) == 0) {
		writeError(w, http.StatusBadRequest, "invalid_request", "asset and fixed_version or item_ids are required")
		return
	}
	targets, err := s.remediationItemsForGroup(r.Context(), body.Asset, body.Product, body.Fixed, body.ItemIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	if len(targets) == 0 {
		writeError(w, http.StatusConflict, "nothing_to_change", "no open findings match that upgrade on this asset")
		return
	}

	changed := 0
	for _, it := range targets {
		switch body.Action {
		case "claim":
			owner := s.actorName(r)
			if _, err := s.remediate.Update(r.Context(), it.ID, remediate.Patch{Owner: &owner}); err != nil {
				s.log.Warn("group claim: item failed", "id", it.ID, "err", err)
				continue
			}
		case "accept":
			until := s.opts.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, body.Days)
			if body.Days <= 0 || body.Days > 365 {
				writeError(w, http.StatusBadRequest, "invalid_request", "an acceptance needs a review date within a year")
				return
			}
			if _, err := s.remediate.AcceptRisk(r.Context(), it.ID, body.Reason, s.actorName(r), until); err != nil {
				s.log.Warn("group accept: item failed", "id", it.ID, "err", err)
				continue
			}
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "action must be claim or accept")
			return
		}
		changed++
	}
	s.audit(r, "remediation.group_"+body.Action, body.Asset,
		fmt.Sprintf("upgrade=%s product=%s findings=%d", body.Fixed, body.Product, changed))
	writeJSON(w, http.StatusOK, map[string]any{"changed": changed, "action": body.Action})
}
