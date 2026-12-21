package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/improve"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

func (s *Server) analystStates(ctx context.Context) map[string]improve.State {
	if s.improve == nil {
		return nil
	}
	states, err := s.improve.States(ctx)
	if err != nil {
		return nil
	}
	return states
}

func (s *Server) loadProjectedHost(ctx context.Context, host string) (*hostView, []vulnRow, bool, error) {
	var summaryJSON, packagesJSON, finishedAt string
	err := s.store.DB().QueryRowContext(ctx, `SELECT summary_json, packages_json, finished_at
		FROM read_model_hosts WHERE host = ?`, host).Scan(&summaryJSON, &packagesJSON, &finishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	var hv hostView
	if err := json.Unmarshal([]byte(summaryJSON), &hv); err != nil {
		return nil, nil, false, fmt.Errorf("decode projected host: %w", err)
	}
	if err := json.Unmarshal([]byte(packagesJSON), &hv.Packages); err != nil {
		return nil, nil, false, fmt.Errorf("decode projected packages: %w", err)
	}
	if t, err := time.Parse(time.RFC3339, finishedAt); err == nil {
		hv.FinishedAt = t
	}
	feeds, _ := s.feedRows(ctx)
	hv.Feeds = feeds
	// Load the analyst overlay before opening the single-connection query on
	// read_model_findings; SQLite has max one connection and a nested query
	// while rows are open would block until timeout.
	states := s.analystStates(ctx)
	rows, err := s.store.DB().QueryContext(ctx, `SELECT r.row_json FROM read_model_findings f
		JOIN read_model_finding_rows r ON r.finding_id = f.id
		WHERE f.host = ? ORDER BY f.position, f.id`, host)
	if err != nil {
		return nil, nil, false, err
	}
	defer rows.Close()
	findings := []vulnRow{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, nil, false, err
		}
		var row vulnRow
		if err := json.Unmarshal([]byte(raw), &row); err != nil {
			return nil, nil, false, fmt.Errorf("decode projected finding: %w", err)
		}
		if st, ok := states[row.ID]; ok {
			applyAnalystRow(&row, st)
		}
		findings = append(findings, row)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, false, err
	}
	hv.Findings = findings
	return &hv, findings, true, nil
}

func (s *Server) loadProjectedFinding(ctx context.Context, id string) (*vulnRow, bool, error) {
	var raw string
	err := s.store.DB().QueryRowContext(ctx, `SELECT row_json FROM read_model_finding_rows WHERE finding_id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var row vulnRow
	if err := json.Unmarshal([]byte(raw), &row); err != nil {
		return nil, false, fmt.Errorf("decode projected finding: %w", err)
	}
	if states := s.analystStates(ctx); states != nil {
		if st, ok := states[row.ID]; ok {
			applyAnalystRow(&row, st)
		}
	}
	return &row, true, nil
}

// handleAssetsFast serves the asset list from indexed host projections and
// precomputed per-host aggregates, avoiding a full report/findings scan.
func (s *Server) handleAssetsFast(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.ensureReadModel(ctx); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	now := s.opts.Now()
	agentByHost := map[string]fleetAgent{}
	if s.fleet != nil {
		if agents, err := s.fleet.List(ctx); err == nil {
			for _, a := range agents {
				if !a.Revoked {
					agentByHost[strings.ToLower(a.Host)] = fleetAgent{ID: a.ID, Version: a.Version}
				}
			}
		}
	}
	removed := map[string]bool{}
	if s.fleet != nil {
		if rh, err := s.fleet.RemovedHosts(ctx); err == nil {
			removed = rh
		}
	}

	type agg struct {
		findings, actionable, critical, high, kev int
	}
	aggs := map[string]agg{}
	// Apply the analyst overlay to the precomputed scanner aggregates. Overlay
	// rows are rare (human reviews), so querying only the differing rows is cheap.
	overlayRows, err := s.store.DB().QueryContext(ctx, `SELECT f.host, f.effective, f.severity, f.kev, a.applicability
		FROM read_model_findings f JOIN read_model_analyst a ON a.finding_id = f.id
		WHERE a.applicability <> '' AND a.applicability <> f.effective`)
	adjust := func(host, affected, severity string, kev int, sign int) {
		a := aggs[host]
		if !model.IsNotAffectedApplicability(affected) {
			a.findings += sign
			if model.IsActionableApplicability(affected) {
				a.actionable += sign
			}
			switch severity {
			case "critical":
				a.critical += sign
			case "high":
				a.high += sign
			}
			if kev != 0 {
				a.kev += sign
			}
		}
		aggs[host] = a
	}
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	for overlayRows.Next() {
		var host, baseAffected, severity, newAffected string
		var kev int
		if err := overlayRows.Scan(&host, &baseAffected, &severity, &kev, &newAffected); err != nil {
			overlayRows.Close()
			s.writeDatasetError(w, err)
			return
		}
		adjust(host, baseAffected, severity, kev, -1)
		adjust(host, newAffected, severity, kev, 1)
	}
	overlayRows.Close()

	hostRows, err := s.store.DB().QueryContext(ctx, `SELECT host, report_id, finished_at, tool_version, mode,
		os, os_version, arch, is_container, package_count,
		asset_findings, asset_actionable, asset_critical, asset_high, asset_kev FROM read_model_hosts`)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	defer hostRows.Close()
	items := []assetRow{}
	for hostRows.Next() {
		var host, reportID, finishedRaw, toolVersion, mode, osName, osVersion, arch string
		var isContainer, packageCount int
		var base agg
		if err := hostRows.Scan(&host, &reportID, &finishedRaw, &toolVersion, &mode, &osName, &osVersion, &arch,
			&isContainer, &packageCount, &base.findings, &base.actionable, &base.critical, &base.high, &base.kev); err != nil {
			s.writeDatasetError(w, err)
			return
		}
		finished, _ := time.Parse(time.RFC3339, finishedRaw)
		row := assetRow{
			Host: host, OS: osName, OSVersion: osVersion, Arch: arch,
			Packages: packageCount, LastScan: finished.UTC().Format(time.RFC3339),
			Stale:    now.Sub(finished) > staleAfterDays*24*time.Hour,
			ScanTool: toolVersion, Mode: mode, ReportID: reportID,
			IsContainer: isContainer == 1,
		}
		if removed[strings.ToLower(host)] {
			if _, live := agentByHost[strings.ToLower(host)]; !live {
				continue
			}
		}
		if a, ok := agentByHost[strings.ToLower(host)]; ok {
			row.AgentVersion = a.Version
			row.AgentID = a.ID
			row.AgentOutdated = a.Version != "" && toolVersion != "" && a.Version != toolVersion
		}
		if row.Stale && isPseudoAsset(host) {
			row.StaleReason = "created from a file or image, not a machine: re-run that scan to refresh it"
		} else if row.Stale && row.AgentID == "" {
			row.StaleReason = "no agent is enrolled for this host, so it cannot be rescanned from here"
		}
		if delta, ok := aggs[host]; ok {
			// aggs holds only the overlay adjustments; add them to base totals.
			row.Findings = base.findings + delta.findings
			row.Actionable = base.actionable + delta.actionable
			row.Critical = base.critical + delta.critical
			row.High = base.high + delta.high
			row.KEV = base.kev + delta.kev
		} else {
			row.Findings, row.Actionable, row.Critical, row.High, row.KEV = base.findings, base.actionable, base.critical, base.high, base.kev
		}
		items = append(items, row)
	}
	if err := hostRows.Err(); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Actionable != items[j].Actionable {
			return items[i].Actionable > items[j].Actionable
		}
		return items[i].Host < items[j].Host
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

type fleetAgent struct {
	ID      string
	Version string
}

type assetRow struct {
	Host          string `json:"host"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	Arch          string `json:"arch,omitempty"`
	Packages      int    `json:"packages"`
	Findings      int    `json:"findings"`
	Actionable    int    `json:"actionable"`
	Critical      int    `json:"critical"`
	High          int    `json:"high"`
	KEV           int    `json:"kev"`
	LastScan      string `json:"last_scan"`
	Stale         bool   `json:"stale"`
	ScanTool      string `json:"scan_tool,omitempty"`
	AgentVersion  string `json:"agent_version,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	StaleReason   string `json:"stale_reason,omitempty"`
	AgentOutdated bool   `json:"agent_outdated,omitempty"`
	Mode          string `json:"mode,omitempty"`
	ReportID      string `json:"report_id,omitempty"`
	IsContainer   bool   `json:"is_container,omitempty"`
}

// handleAssetDetailFast loads one projected host and its findings via direct
// indexed lookups instead of scanning every host on every request.
func (s *Server) handleAssetDetailFast(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.ensureReadModel(ctx); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	host := r.PathValue("host")
	hv, findings, ok, err := s.loadProjectedHost(ctx, host)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "asset_not_found", "no assessment recorded for this asset")
		return
	}
	history, err := s.store.ListHostRuns(ctx, host, 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "history_error", err.Error())
		return
	}
	if findings == nil {
		findings = []vulnRow{}
	}
	hv.Findings = findings
	skipped := hv.Skipped
	if skipped == nil {
		skipped = []skippedRow{}
	}
	errorsList := hv.Errors
	if errorsList == nil {
		errorsList = []string{}
	}
	if history == nil {
		history = []intel.RunSummary{}
	}
	pkgs := hv.Packages
	limit := 500
	if len(pkgs) > limit {
		pkgs = pkgs[:limit]
	}
	agentID := ""
	agentVersion := ""
	if s.fleet != nil {
		if agents, err := s.fleet.List(ctx); err == nil {
			for _, a := range agents {
				if !a.Revoked && strings.EqualFold(a.Host, hv.Host) {
					agentID = a.ID
					agentVersion = a.Version
					break
				}
			}
		}
	}
	if agentVersion == "" {
		agentVersion = s.enrolledAgentVersion(r, hv.Host)
	}
	coverageNotices := append([]string{}, hv.Coverage.NotCovered...)
	if coverageNotices == nil {
		coverageNotices = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"coverage_notices": coverageNotices,
		"host":             hv.Host,
		"asset":            hv.Asset,
		"report_id":        hv.ReportID,
		"last_scan":        hv.FinishedAt.UTC().Format(time.RFC3339),
		"mode":             hv.Mode,
		"offline":          hv.Offline,
		"agent_id":         agentID,
		"agent": map[string]any{
			"scan_tool": hv.ToolVersion,
			"last_scan": hv.FinishedAt.UTC().Format(time.RFC3339),
			"version":   agentVersion,
		},
		"packages":              pkgs,
		"package_count":         len(hv.Packages),
		"packages_truncated":    len(hv.Packages) > limit,
		"findings":              findings,
		"coverage":              hv.Coverage,
		"complete":              hv.Complete,
		"incomplete_reasons":    hv.IncompleteReasons,
		"evidence_completeness": hv.EvidenceCompleteness,
		"skipped":               skipped,
		"suppressed":            suppressedList(hv.Suppressed),
		"errors":                errorsList,
		"policy":                hv.Policy,
		"history":               history,
	})
}

// handleVulnerabilityDetailFast loads one projected finding instead of all.
func (s *Server) handleVulnerabilityDetailFast(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.ensureReadModel(ctx); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	id := r.PathValue("id")
	v, ok, err := s.loadProjectedFinding(ctx, id)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "finding_not_found", "no finding with that identifier in the stored assessments")
		return
	}
	var findingKey string
	if s.remediate != nil {
		item, err := s.remediate.FindForFinding(ctx, v.Asset, v.CVE, v.Product, v.InstalledVersion)
		switch {
		case err == nil:
			v.WorkItem = &remediationView{Item: *item, Overdue: item.Overdue(s.opts.Now())}
			findingKey = item.FindingKey
		case !errors.Is(err, remediate.ErrNotFound):
			s.log.Warn("look up remediation item for finding", "finding", id, "err", err)
		}
	}
	if s.tickets != nil {
		if findingKey == "" {
			findingKey = remediate.FindingKey(v.Asset, modelFindingFor(v))
		}
		if tickets, err := s.tickets.ForFinding(ctx, findingKey); err != nil {
			s.log.Warn("look up tickets for finding", "finding", id, "err", err)
		} else {
			v.GitLabTickets = tickets
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// handleVulnerabilitiesFast filters, facets, sorts and paginates in SQL over
// the narrow projected findings table. Facets and host summaries come from
// precomputed per-host aggregates; row JSON is fetched only for the page.
func (s *Server) handleVulnerabilitiesFast(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.ensureReadModel(ctx); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	q := r.URL.Query()
	state := filterState{
		Query:         strings.TrimSpace(q.Get("q")),
		Severity:      splitList(q.Get("severity")),
		Applicability: splitList(q.Get("applicability")),
		Category:      strings.TrimSpace(q.Get("category")),
		KEV:           q.Get("kev") == "true",
		Fix:           q.Get("fix"),
		Asset:         q.Get("asset"),
		Sort:          q.Get("sort"),
		Order:         q.Get("order"),
	}
	if state.Sort == "" {
		state.Sort = "risk"
	}
	if state.Order == "" {
		state.Order = "desc"
	}
	db := s.store.DB()
	const eff = `COALESCE(NULLIF(a.applicability,''), f.effective)`
	const from = ` FROM read_model_findings f LEFT JOIN read_model_analyst a ON a.finding_id = f.id`

	// Facets are computed over the full projected finding set, matching the
	// original in-memory implementation (facets describe the corpus, not the
	// currently filtered page). All counts come from precomputed host sums.
	facets := vulnFacets{Severity: []countRow{}}
	var sevCrit, sevHigh, sevMed, sevLow, sevUnknown int
	var effConfirmed, effValidated, effProbable, effPotential, effNeeds, effNotAffected int
	var catOS, catApplication, catService int
	var kevTotal, fixTotal int
	if err := db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(severity_critical),0), COALESCE(SUM(severity_high),0), COALESCE(SUM(severity_medium),0),
		COALESCE(SUM(severity_low),0), COALESCE(SUM(severity_unknown),0),
		COALESCE(SUM(eff_confirmed),0), COALESCE(SUM(eff_validated),0), COALESCE(SUM(eff_probable),0),
		COALESCE(SUM(eff_potential),0), COALESCE(SUM(eff_needs),0), COALESCE(SUM(eff_not_affected),0),
		COALESCE(SUM(cat_os),0), COALESCE(SUM(cat_application),0), COALESCE(SUM(cat_service),0),
		COALESCE(SUM(kev_count),0), COALESCE(SUM(fix_available),0)
		FROM read_model_hosts`).Scan(
		&sevCrit, &sevHigh, &sevMed, &sevLow, &sevUnknown,
		&effConfirmed, &effValidated, &effProbable, &effPotential, &effNeeds, &effNotAffected,
		&catOS, &catApplication, &catService, &kevTotal, &fixTotal,
	); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	sevCounts := map[string]int{"critical": sevCrit, "high": sevHigh, "medium": sevMed, "low": sevLow, "unknown": sevUnknown}
	appCounts := map[string]int{
		"confirmed_applicability": effConfirmed, "validated_behavior": effValidated, "probable": effProbable,
		"potential": effPotential, "needs_investigation": effNeeds, "not_affected": effNotAffected,
	}
	catCounts := map[string]int{"os": catOS, "application": catApplication, "service": catService}
	// Adjust applicability facets for analyst corrections (rare). Effective
	// changes do not alter severity/category/KEV/fix-available totals.
	overlayRows, err := db.QueryContext(ctx, `SELECT f.effective, a.applicability, f.kev, f.fixed_version <> ''
		FROM read_model_findings f JOIN read_model_analyst a ON a.finding_id = f.id
		WHERE a.applicability <> '' AND a.applicability <> f.effective`)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	for overlayRows.Next() {
		var baseAffected, newAffected string
		var kev, fix int
		if err := overlayRows.Scan(&baseAffected, &newAffected, &kev, &fix); err != nil {
			overlayRows.Close()
			s.writeDatasetError(w, err)
			return
		}
		appCounts[baseAffected]--
		appCounts[newAffected]++
		baseActive, newActive := 0, 0
		if !model.IsNotAffectedApplicability(baseAffected) {
			baseActive = 1
		}
		if !model.IsNotAffectedApplicability(newAffected) {
			newActive = 1
		}
		if kev != 0 {
			kevTotal += newActive - baseActive
		}
		if fix != 0 {
			fixTotal += newActive - baseActive
		}
	}
	overlayRows.Close()
	for _, sev := range []string{"critical", "high", "medium", "low", "unknown"} {
		facets.Severity = append(facets.Severity, countRow{Key: sev, Count: sevCounts[sev]})
	}
	for _, app := range []string{"confirmed_applicability", "validated_behavior", "probable", "potential", "needs_investigation", "not_affected"} {
		if appCounts[app] == 0 {
			continue
		}
		facets.Applicability = append(facets.Applicability, countRow{Key: app, Count: appCounts[app]})
	}
	for _, cat := range []string{"os", "application", "service"} {
		if catCounts[cat] == 0 {
			continue
		}
		facets.Category = append(facets.Category, countRow{Key: cat, Count: catCounts[cat]})
	}
	assetRows, err := db.QueryContext(ctx, `SELECT host, finding_count FROM read_model_hosts WHERE finding_count > 0 ORDER BY host`)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	for assetRows.Next() {
		var asset string
		var n int
		if err := assetRows.Scan(&asset, &n); err != nil {
			assetRows.Close()
			s.writeDatasetError(w, err)
			return
		}
		facets.Assets = append(facets.Assets, countRow{Key: asset, Count: n})
	}
	assetRows.Close()
	facets.KEV = kevTotal
	facets.FixAvailable = fixTotal

	where := []string{"1=1"}
	args := []any{}
	if !state.includeNotAffected() {
		where = append(where, eff+" <> 'not_affected'")
	}
	if len(state.Severity) > 0 {
		ph := make([]string, len(state.Severity))
		for i, s := range state.Severity {
			ph[i] = "?"
			args = append(args, s)
		}
		where = append(where, "f.severity IN ("+strings.Join(ph, ",")+")")
	}
	if len(state.Applicability) > 0 {
		ph := make([]string, len(state.Applicability))
		for i, s := range state.Applicability {
			ph[i] = "?"
			args = append(args, s)
		}
		where = append(where, eff+" IN ("+strings.Join(ph, ",")+")")
	}
	if state.KEV {
		where = append(where, "f.kev = 1")
	}
	switch state.Fix {
	case "available":
		where = append(where, "f.fixed_version <> ''")
	case "none":
		where = append(where, "f.fixed_version = ''")
	}
	if state.Asset != "" {
		where = append(where, "LOWER(f.asset) = LOWER(?)")
		args = append(args, state.Asset)
	}
	if state.Category != "" {
		where = append(where, "f.category = ?")
		args = append(args, state.Category)
	}
	if state.Query != "" {
		where = append(where, "instr(f.search_text, ?) > 0")
		args = append(args, strings.ToLower(state.Query))
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*)`+from+` WHERE `+whereSQL, args...).Scan(&total); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	offset, limit := paginate(q)
	if offset > total {
		offset = total
	}
	dir := "DESC"
	if strings.EqualFold(state.Order, "asc") {
		dir = "ASC"
	}
	rank := "CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'unknown' THEN 1 ELSE 0 END"
	orderBy := "f.risk_score " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	switch state.Sort {
	case "severity":
		orderBy = rank + " " + dir + ", f.risk_score " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	case "epss":
		orderBy = "f.epss_score " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	case "kev":
		orderBy = "f.kev " + dir + ", f.risk_score " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	case "first_seen":
		orderBy = "f.first_seen " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	case "cve":
		orderBy = "f.cve " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	case "asset":
		orderBy = "f.asset " + dir + ", f.id ASC, f.cve ASC, f.asset ASC"
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	idRows, err := db.QueryContext(ctx, `SELECT f.id`+from+` WHERE `+whereSQL+` ORDER BY `+orderBy+` LIMIT ? OFFSET ?`, pageArgs...) // #nosec G202 -- from/where/order are fixed SQL fragments and generated placeholders; all values are bound parameters
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	ids := []string{}
	for idRows.Next() {
		var id string
		if err := idRows.Scan(&id); err != nil {
			idRows.Close()
			s.writeDatasetError(w, err)
			return
		}
		ids = append(ids, id)
	}
	idRows.Close()
	states := s.analystStates(ctx)
	items := []vulnRow{}
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		rowArgs := make([]any, len(ids))
		for i, id := range ids {
			ph[i] = "?"
			rowArgs[i] = id
		}
		rowQuery := `SELECT finding_id, row_json FROM read_model_finding_rows WHERE finding_id IN (` + strings.Join(ph, ",") + `)` // #nosec G202 -- ph contains only generated "?" placeholders; IDs are bound as parameters
		rowRows, err := db.QueryContext(ctx, rowQuery, rowArgs...)
		if err != nil {
			s.writeDatasetError(w, err)
			return
		}
		rowsByID := make(map[string]string, len(ids))
		for rowRows.Next() {
			var id, raw string
			if err := rowRows.Scan(&id, &raw); err != nil {
				rowRows.Close()
				s.writeDatasetError(w, err)
				return
			}
			rowsByID[id] = raw
		}
		rowRows.Close()
		for _, id := range ids {
			raw, ok := rowsByID[id]
			if !ok {
				s.writeDatasetError(w, fmt.Errorf("projected finding row missing for %s", id))
				return
			}
			var row vulnRow
			if err := json.Unmarshal([]byte(raw), &row); err != nil {
				s.writeDatasetError(w, fmt.Errorf("decode projected finding: %w", err))
				return
			}
			if st, ok := states[row.ID]; ok {
				applyAnalystRow(&row, st)
			}
			items = append(items, row)
		}
	}
	writeJSON(w, http.StatusOK, vulnListResponse{
		Total: total, Items: items, Facets: facets, Applied: state,
	})
}

// overviewContrib is the per-finding contribution to overview metrics under a
// given effective applicability. Used to adjust precomputed host aggregates
// when an analyst overlay changes a finding's effective classification.
type overviewContrib struct {
	total, actionable, needs, critical, high, medium, low, unknown, kev int
	appFindings, appActionable, appKEV, osFindings, osActionable        int
}

func overviewContribution(affected, severity string, kev bool, category string) overviewContrib {
	var c overviewContrib
	if model.IsNotAffectedApplicability(affected) {
		return c
	}
	c.total = 1
	switch severity {
	case "critical":
		c.critical = 1
	case "high":
		c.high = 1
	case "medium":
		c.medium = 1
	case "low":
		c.low = 1
	case "unknown":
		c.unknown = 1
	}
	actionable := model.IsActionableApplicability(affected)
	if actionable {
		c.actionable = 1
	} else if affected == "needs_investigation" {
		c.needs = 1
	}
	if kev {
		c.kev = 1
	}
	if category == "application" {
		c.appFindings = 1
		if actionable {
			c.appActionable = 1
		}
		if kev {
			c.appKEV = 1
		}
	} else {
		c.osFindings = 1
		if actionable {
			c.osActionable = 1
		}
	}
	return c
}

func addOverviewContrib(m *overviewMetrics, sev map[string]int, c overviewContrib, sign int) {
	m.Total += sign * c.total
	m.Actionable += sign * c.actionable
	m.NeedsInvestigation += sign * c.needs
	m.Critical += sign * c.critical
	m.High += sign * c.high
	m.Medium += sign * c.medium
	m.Low += sign * c.low
	m.KEV += sign * c.kev
	m.AppFindings += sign * c.appFindings
	m.AppActionable += sign * c.appActionable
	m.AppKEV += sign * c.appKEV
	m.OSFindings += sign * c.osFindings
	m.OSActionable += sign * c.osActionable
	if c.critical != 0 {
		sev["critical"] += sign * c.critical
	}
	if c.high != 0 {
		sev["high"] += sign * c.high
	}
	if c.medium != 0 {
		sev["medium"] += sign * c.medium
	}
	if c.low != 0 {
		sev["low"] += sign * c.low
	}
	if c.unknown != 0 {
		sev["unknown"] += sign * c.unknown
	}
}

// handleOverviewFast computes the dashboard summary from precomputed host
// aggregates plus a small top-N priority query instead of rebuilding the full
// fleet dataset in memory.
func (s *Server) handleOverviewFast(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.ensureReadModel(ctx); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	db := s.store.DB()
	removed := map[string]bool{}
	live := map[string]bool{}
	if s.fleet != nil {
		var err error
		removed, err = s.fleet.RemovedHosts(ctx)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "fleet_error", err.Error())
			return
		}
		agents, err := s.fleet.List(ctx)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "fleet_error", err.Error())
			return
		}
		for _, a := range agents {
			if !a.Revoked {
				live[strings.ToLower(a.Host)] = true
			}
		}
	}
	resp := overviewResponse{
		Severity: []countRow{}, Priority: []vulnRow{}, Activity: []activityRow{},
		Feeds: []feedRow{}, Limits: []string{}, Errors: []string{},
	}
	limitations := map[string]bool{}
	appsAgg := &appCoverageSummary{}
	appsSeen := false
	sevCounts := map[string]int{}
	hostCount := 0

	type hostInfo struct {
		host, finishedAt string
		completeState    int
		limitations      []string
		errors           []string
		incomplete       []string
		appDiscovered    int
		appEvaluated     int
		appUnmapped      int
		appWithFindings  int
		appNVDMissing    int
		hasApps          int
	}
	var hosts []hostInfo
	rows, err := db.QueryContext(ctx, `SELECT host, finished_at, complete_state,
		limitations_json, errors_json, incomplete_json,
		ov_total, ov_actionable, ov_needs, ov_critical, ov_high, ov_medium, ov_low, ov_unknown, ov_kev,
		ov_app_findings, ov_app_actionable, ov_app_kev, ov_os_findings, ov_os_actionable,
		app_discovered, app_evaluated, app_unmapped, app_with_findings, app_nvd_missing, has_apps
		FROM read_model_hosts ORDER BY host`)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	for rows.Next() {
		var hi hostInfo
		var limJSON, errJSON, incJSON string
		var ovTotal, ovAct, ovNeeds, ovCrit, ovHigh, ovMed, ovLow, ovUnknown, ovKEV int
		var ovAppF, ovAppA, ovAppK, ovOSF, ovOSA int
		var appDisc, appEval, appUnm, appWF, appNVD int
		if err := rows.Scan(&hi.host, &hi.finishedAt, &hi.completeState, &limJSON, &errJSON, &incJSON,
			&ovTotal, &ovAct, &ovNeeds, &ovCrit, &ovHigh, &ovMed, &ovLow, &ovUnknown, &ovKEV,
			&ovAppF, &ovAppA, &ovAppK, &ovOSF, &ovOSA,
			&appDisc, &appEval, &appUnm, &appWF, &appNVD, &hi.hasApps); err != nil {
			rows.Close()
			s.writeDatasetError(w, err)
			return
		}
		hostCount++
		resp.Metrics.Total += ovTotal
		resp.Metrics.Actionable += ovAct
		resp.Metrics.NeedsInvestigation += ovNeeds
		resp.Metrics.Critical += ovCrit
		resp.Metrics.High += ovHigh
		resp.Metrics.Medium += ovMed
		resp.Metrics.Low += ovLow
		resp.Metrics.KEV += ovKEV
		resp.Metrics.AppFindings += ovAppF
		resp.Metrics.AppActionable += ovAppA
		resp.Metrics.AppKEV += ovAppK
		resp.Metrics.OSFindings += ovOSF
		resp.Metrics.OSActionable += ovOSA
		sevCounts["critical"] += ovCrit
		sevCounts["high"] += ovHigh
		sevCounts["medium"] += ovMed
		sevCounts["low"] += ovLow
		sevCounts["unknown"] += ovUnknown
		if hi.hasApps != 0 {
			appsSeen = true
			appsAgg.AppsDiscovered += appDisc
			appsAgg.AppsEvaluated += appEval
			appsAgg.AppsUnmapped += appUnm
			appsAgg.AppsWithFindings += appWF
			appsAgg.NVDMissing += appNVD
		}
		if err := json.Unmarshal([]byte(limJSON), &hi.limitations); err != nil {
			hi.limitations = nil
		}
		if err := json.Unmarshal([]byte(errJSON), &hi.errors); err != nil {
			hi.errors = nil
		}
		if err := json.Unmarshal([]byte(incJSON), &hi.incomplete); err != nil {
			hi.incomplete = nil
		}
		for _, l := range hi.limitations {
			limitations[l] = true
		}
		for _, e := range hi.errors {
			resp.Errors = append(resp.Errors, hi.host+": "+e)
		}
		hosts = append(hosts, hi)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		s.writeDatasetError(w, err)
		return
	}
	rows.Close()

	// Reviewed counts every active analyst overlay on a projected finding,
	// matching the original loop (which incremented before applicability).
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM read_model_analyst a
		JOIN read_model_findings f ON f.id = a.finding_id`).Scan(&resp.Reviewed); err != nil {
		s.writeDatasetError(w, err)
		return
	}
	// Apply analyst overlay deltas only for rows whose effective classification
	// actually changes.
	ovRows, err := db.QueryContext(ctx, `SELECT f.host, f.effective, a.applicability, f.severity, f.kev, f.category, f.product
		FROM read_model_findings f JOIN read_model_analyst a ON a.finding_id = f.id
		WHERE a.applicability <> '' AND a.applicability <> f.effective`)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	affectedAppHosts := map[string]bool{}
	for ovRows.Next() {
		var host, baseAff, newAff, severity, category, product string
		var kev int
		if err := ovRows.Scan(&host, &baseAff, &newAff, &severity, &kev, &category, &product); err != nil {
			ovRows.Close()
			s.writeDatasetError(w, err)
			return
		}
		addOverviewContrib(&resp.Metrics, sevCounts, overviewContribution(baseAff, severity, kev != 0, category), -1)
		addOverviewContrib(&resp.Metrics, sevCounts, overviewContribution(newAff, severity, kev != 0, category), 1)
		if category == "application" {
			affectedAppHosts[host] = true
		}
	}
	ovRows.Close()
	for host := range affectedAppHosts {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT f.product) FROM read_model_findings f
			LEFT JOIN read_model_analyst a ON a.finding_id = f.id
			WHERE f.host = ? AND f.category = 'application'
			  AND COALESCE(NULLIF(a.applicability,''), f.effective) <> 'not_affected'`, host).Scan(&n); err != nil {
			s.writeDatasetError(w, err)
			return
		}
		// Replace this host's base app_with_findings with the overlay-aware value.
		var base int
		_ = db.QueryRowContext(ctx, `SELECT app_with_findings FROM read_model_hosts WHERE host = ?`, host).Scan(&base)
		appsAgg.AppsWithFindings += n - base
	}

	if appsSeen {
		resp.Apps = appsAgg
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "unknown"} {
		resp.Severity = append(resp.Severity, countRow{Key: sev, Count: sevCounts[sev]})
	}

	// Priority: top active findings by risk, with analyst overlay applied.
	prioRows, err := db.QueryContext(ctx, `SELECT f.id FROM read_model_findings f
		LEFT JOIN read_model_analyst a ON a.finding_id = f.id
		WHERE COALESCE(NULLIF(a.applicability,''), f.effective) <> 'not_affected'
		ORDER BY f.risk_score DESC, f.id ASC LIMIT 8`)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	var prioIDs []string
	for prioRows.Next() {
		var id string
		if err := prioRows.Scan(&id); err != nil {
			prioRows.Close()
			s.writeDatasetError(w, err)
			return
		}
		prioIDs = append(prioIDs, id)
	}
	prioRows.Close()
	states := s.analystStates(ctx)
	for _, id := range prioIDs {
		var raw string
		err := db.QueryRowContext(ctx, `SELECT row_json FROM read_model_finding_rows WHERE finding_id = ?`, id).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			// A concurrent ingest projected/replaced this host between the id
			// query and the row read. Skip this page's stale id; the next read
			// sees the new generation instead of returning a 500.
			continue
		}
		if err != nil {
			s.writeDatasetError(w, err)
			return
		}
		var row vulnRow
		if err := json.Unmarshal([]byte(raw), &row); err != nil {
			s.writeDatasetError(w, fmt.Errorf("decode projected finding: %w", err))
			return
		}
		if st, ok := states[row.ID]; ok {
			applyAnalystRow(&row, st)
		}
		resp.Priority = append(resp.Priority, row)
	}
	if counts, err := s.improve.CountByStatus(ctx); err == nil {
		resp.ImprovementsAvailable = counts["awaiting_approval"] + counts["proposed"] +
			counts["testing"] + counts["discovered"] + counts["researching"]
	}

	now := s.opts.Now()
	resp.HasData = hostCount > 0
	for _, hi := range hosts {
		key := strings.ToLower(hi.host)
		if removed[key] && !live[key] {
			continue
		}
		delete(live, key)
		resp.Metrics.Assets++
		if hi.completeState == 1 {
			resp.Coverage.Assessed++
		} else {
			resp.Coverage.Incomplete++
		}
		for _, reason := range hi.incomplete {
			limitations[hi.host+": "+reason] = true
		}
		if finished, err := time.Parse(time.RFC3339, hi.finishedAt); err == nil {
			if now.Sub(finished) > staleAfterDays*24*time.Hour && !isPseudoAsset(hi.host) {
				resp.Coverage.Stale++
			}
			scanAt := finished.UTC().Format(time.RFC3339)
			if resp.Coverage.LastScanAt == "" || scanAt > resp.Coverage.LastScanAt {
				resp.Coverage.LastScanAt = scanAt
			}
		}
	}
	resp.Coverage.Incomplete += len(live)
	resp.Coverage.StaleAfterDays = staleAfterDays

	// Only active endpoint jobs need reconciling here; historical rows were
	// backfilled at startup and terminal receipts write their own job row.
	s.reconcileActiveAgentJobs(ctx)
	jobs, _ := s.store.ListScanJobs(ctx, 12)
	linked := map[string]bool{}
	for _, j := range jobs {
		if j.ReportID != "" {
			linked[j.ReportID] = true
		}
		row := activityRow{ID: j.ID, Kind: j.Kind, Host: j.Host, Status: j.Status,
			Stage: j.Stage, Percent: j.Percent, Error: j.Error}
		if j.FinishedAt != nil {
			row.FinishedAt = j.FinishedAt.UTC().Format(time.RFC3339)
		}
		if j.Status == intel.JobFailed && j.FinishedAt != nil && now.Sub(*j.FinishedAt) < 24*time.Hour {
			resp.Coverage.FailedRecent++
		}
		resp.Activity = append(resp.Activity, row)
	}
	if runs, err := s.store.ListRuns(ctx, 200); err == nil {
		for _, run := range runs {
			if len(resp.Activity) >= 12 {
				break
			}
			if linked[run.ID] {
				continue
			}
			status, kind := "completed", run.Mode
			if kind == "" {
				kind = "unknown"
			}
			if run.Complete == nil {
				status = "unknown"
			} else if !*run.Complete {
				status = "incomplete"
			}
			resp.Activity = append(resp.Activity, activityRow{
				ID: run.ID, Kind: kind, Host: run.Host, Status: status, Error: strings.Join(run.IncompleteReasons, ", "),
				FinishedAt: run.FinishedAt.UTC().Format(time.RFC3339),
				Findings:   run.Findings, Actionable: run.Actionable, KEV: run.KEVCount, Percent: 100,
			})
		}
	}
	resp.Feeds, _ = s.feedRows(ctx)
	for l := range limitations {
		resp.Limits = append(resp.Limits, l)
	}
	sort.Strings(resp.Limits)
	writeJSON(w, http.StatusOK, resp)
}
