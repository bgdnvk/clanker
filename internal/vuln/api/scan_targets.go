package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

// Scan-target selection for the New Scan screen.
//
// A scan target is an active enrolled agent enriched with its latest asset
// projection and ownership metadata. Assets without an enrolled agent cannot
// be asked to scan themselves, so they are not offered as scan targets.

type scanTarget struct {
	AgentID      string      `json:"agent_id"`
	Host         string      `json:"host"`
	IPAddress    string      `json:"ip_address,omitempty"`
	OS           string      `json:"os"`
	OSVersion    string      `json:"os_version,omitempty"`
	Group        string      `json:"group"`
	Tags         []string    `json:"tags"`
	Online       bool        `json:"online"`
	Watching     bool        `json:"watching"`
	AgentState   string      `json:"agent_state"`
	AgentVersion string      `json:"agent_version,omitempty"`
	LastScan     string      `json:"last_scan,omitempty"`
	ScanStatus   string      `json:"scan_status"`
	Findings     int         `json:"findings"`
	Actionable   int         `json:"actionable"`
	Critical     int         `json:"critical"`
	High         int         `json:"high"`
	KEV          int         `json:"kev"`
	Severity     string      `json:"severity"`
	Stale        bool        `json:"stale"`
	Task         *fleet.Task `json:"task,omitempty"`

	lastScanTime time.Time
	hasReport    bool
	sevRank      int
}

type targetFacet struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

type scanTargetFacets struct {
	OS           []targetFacet `json:"os"`
	Groups       []targetFacet `json:"groups"`
	Tags         []targetFacet `json:"tags"`
	ScanStatuses []targetFacet `json:"scan_statuses"`
}

type scanTargetFilter struct {
	q            string
	os           string
	group        string
	tags         []string
	connectivity string
	lastScan     string
	severity     string
	scanStatus   string
	sortBy       string
	order        string
	page         int
	pageSize     int
}

type scanTargetReport struct {
	Host          string
	ReportID      string
	FinishedAt    string
	ToolVersion   string
	Mode          string
	OS            string
	OSVersion     string
	Arch          string
	CompleteState int
	Findings      int
	Actionable    int
	Critical      int
	High          int
	KEV           int
	SevCritical   int
	SevHigh       int
	SevMedium     int
	SevLow        int
}

var severityRank = map[string]int{
	"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

func parseScanTargetFilter(r *http.Request) (scanTargetFilter, error) {
	q := r.URL.Query()
	f := scanTargetFilter{
		q:            strings.ToLower(strings.TrimSpace(q.Get("q"))),
		os:           strings.TrimSpace(q.Get("os")),
		group:        strings.TrimSpace(q.Get("group")),
		connectivity: strings.ToLower(strings.TrimSpace(q.Get("connectivity"))),
		lastScan:     strings.ToLower(strings.TrimSpace(q.Get("last_scan"))),
		severity:     strings.ToLower(strings.TrimSpace(q.Get("severity"))),
		scanStatus:   strings.ToLower(strings.TrimSpace(q.Get("scan_status"))),
		sortBy:       strings.ToLower(strings.TrimSpace(q.Get("sort"))),
		order:        strings.ToLower(strings.TrimSpace(q.Get("order"))),
		page:         1,
		pageSize:     50,
	}
	for _, raw := range q["tag"] {
		for _, part := range strings.Split(raw, ",") {
			if t := strings.ToLower(strings.TrimSpace(part)); t != "" {
				f.tags = append(f.tags, t)
			}
		}
	}
	if f.connectivity != "" && f.connectivity != "online" && f.connectivity != "offline" {
		return f, fmt.Errorf("connectivity must be online or offline")
	}
	if f.severity != "" && f.severity != "any" && severityRank[f.severity] == 0 {
		return f, fmt.Errorf("severity must be any, critical, high, medium or low")
	}
	if f.severity == "any" {
		f.severity = ""
	}
	if f.scanStatus != "" && f.scanStatus != "any" {
		switch f.scanStatus {
		case "never", "completed", "failed", "scanning", "queued":
		default:
			return f, fmt.Errorf("scan_status must be any, never, completed, failed, scanning or queued")
		}
	} else {
		f.scanStatus = ""
	}
	if f.lastScan != "" && f.lastScan != "any" {
		switch {
		case f.lastScan == "never", f.lastScan == "scanned":
		case strings.HasPrefix(f.lastScan, "within:"), strings.HasPrefix(f.lastScan, "older:"):
			n, err := strconv.Atoi(strings.SplitN(f.lastScan, ":", 2)[1])
			if err != nil || n <= 0 || n > 3650 {
				return f, fmt.Errorf("last_scan timeframe must be between 1 and 3650 days")
			}
		default:
			return f, fmt.Errorf("last_scan must be any, never, scanned, within:N or older:N")
		}
	} else {
		f.lastScan = ""
	}
	if f.sortBy == "" {
		f.sortBy = "hostname"
	}
	if f.sortBy != "hostname" && f.sortBy != "last_scan" && f.sortBy != "findings" {
		return f, fmt.Errorf("sort must be hostname, last_scan or findings")
	}
	if f.order == "" {
		f.order = "asc"
	}
	if f.order != "asc" && f.order != "desc" {
		return f, fmt.Errorf("order must be asc or desc")
	}
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return f, fmt.Errorf("page must be a positive integer")
		}
		f.page = n
	}
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return f, fmt.Errorf("page_size must be between 1 and 200")
		}
		f.pageSize = n
	}
	return f, nil
}

func (s *Server) loadScanTargetReports(ctx context.Context) (map[string]scanTargetReport, error) {
	rows, err := s.store.DB().QueryContext(ctx, `SELECT host, report_id, finished_at, tool_version, mode,
		os, os_version, arch, complete_state, asset_findings, asset_actionable, asset_critical, asset_high,
		asset_kev, severity_critical, severity_high, severity_medium, severity_low
		FROM read_model_hosts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]scanTargetReport{}
	for rows.Next() {
		var r scanTargetReport
		if err := rows.Scan(&r.Host, &r.ReportID, &r.FinishedAt, &r.ToolVersion, &r.Mode,
			&r.OS, &r.OSVersion, &r.Arch, &r.CompleteState, &r.Findings, &r.Actionable,
			&r.Critical, &r.High, &r.KEV, &r.SevCritical, &r.SevHigh, &r.SevMedium, &r.SevLow); err != nil {
			return nil, err
		}
		out[strings.ToLower(strings.TrimSpace(r.Host))] = r
	}
	return out, rows.Err()
}

func ownershipTags(o remediate.Ownership) []string {
	tags := []string{}
	add := func(prefix, value string) {
		if v := strings.TrimSpace(value); v != "" {
			tags = append(tags, prefix+":"+v)
		}
	}
	add("environment", o.Environment)
	add("service", o.Service)
	add("criticality", o.Criticality)
	add("exposure", o.Exposure)
	sort.Strings(tags)
	return tags
}

func targetScanStatus(task *fleet.Task, report *scanTargetReport) string {
	if task != nil {
		switch task.Status {
		case fleet.TaskQueued:
			return "queued"
		case fleet.TaskRunning:
			return "scanning"
		case fleet.TaskFailed:
			return "failed"
		}
	}
	if report == nil {
		return "never"
	}
	if report.CompleteState == 0 {
		return "failed"
	}
	return "completed"
}

func targetSeverity(r *scanTargetReport) (string, int) {
	if r == nil {
		return "none", 0
	}
	switch {
	case r.SevCritical > 0:
		return "critical", severityRank["critical"]
	case r.SevHigh > 0:
		return "high", severityRank["high"]
	case r.SevMedium > 0:
		return "medium", severityRank["medium"]
	case r.SevLow > 0:
		return "low", severityRank["low"]
	default:
		return "none", 0
	}
}

func (s *Server) allScanTargets(ctx context.Context) ([]scanTarget, error) {
	if err := s.ensureReadModel(ctx); err != nil {
		return nil, err
	}
	agents, err := s.fleet.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	reports, err := s.loadScanTargetReports(ctx)
	if err != nil {
		return nil, fmt.Errorf("load asset summaries: %w", err)
	}
	tasks, err := s.fleet.LatestTasks(ctx)
	if err != nil {
		return nil, fmt.Errorf("load latest tasks: %w", err)
	}
	ownership := map[string]remediate.Ownership{}
	if s.remediate != nil {
		if list, err := s.remediate.ListOwnership(ctx, false); err == nil {
			for _, o := range list {
				ownership[strings.ToLower(strings.TrimSpace(o.Asset))] = o
			}
		} else {
			s.log.Warn("list ownership for scan targets", "err", err)
		}
	}
	now := s.opts.Now()
	out := make([]scanTarget, 0, len(agents))
	for _, a := range agents {
		if a.Revoked {
			continue
		}
		lowerHost := strings.ToLower(strings.TrimSpace(a.Host))
		var reportPtr *scanTargetReport
		if r, ok := reports[lowerHost]; ok {
			rc := r
			reportPtr = &rc
		}
		own := ownership[lowerHost]
		group := strings.TrimSpace(own.Team)
		if group == "" {
			group = "Ungrouped"
		}
		watching := s.presence != nil && s.presence.online(a.ID)
		var taskPtr *fleet.Task
		if t, ok := tasks[a.ID]; ok {
			tc := t
			taskPtr = &tc
		}
		taskRunning := taskPtr != nil && taskPtr.Status == fleet.TaskRunning
		online := !a.Revoked && (watching || (a.Online(now) && (taskRunning || a.State == fleet.StateScanning || a.State == fleet.StateReporting)))
		status := targetScanStatus(taskPtr, reportPtr)
		t := scanTarget{
			AgentID:      a.ID,
			Host:         a.Host,
			OS:           a.OS,
			Group:        group,
			Tags:         ownershipTags(own),
			Online:       online,
			Watching:     watching,
			AgentState:   a.State,
			AgentVersion: a.Version,
			ScanStatus:   status,
			Task:         taskPtr,
		}
		if net.ParseIP(strings.TrimSpace(a.Host)) != nil {
			t.IPAddress = strings.TrimSpace(a.Host)
		}
		if reportPtr != nil {
			t.hasReport = true
			t.LastScan = reportPtr.FinishedAt
			if reportPtr.OS != "" {
				t.OS = reportPtr.OS
			}
			t.OSVersion = reportPtr.OSVersion
			t.Findings = reportPtr.Findings
			t.Actionable = reportPtr.Actionable
			t.Critical = reportPtr.Critical
			t.High = reportPtr.High
			t.KEV = reportPtr.KEV
			t.Severity, t.sevRank = targetSeverity(reportPtr)
			if parsed, err := time.Parse(time.RFC3339, reportPtr.FinishedAt); err == nil {
				t.lastScanTime = parsed
				t.Stale = now.Sub(parsed) > staleAfterDays*24*time.Hour
			}
		} else {
			t.Severity, t.sevRank = "none", 0
		}
		out = append(out, t)
	}
	return out, nil
}

func targetMatches(t scanTarget, f scanTargetFilter, now time.Time) bool {
	if f.q != "" && !strings.Contains(strings.ToLower(t.Host), f.q) && !strings.Contains(strings.ToLower(t.IPAddress), f.q) {
		return false
	}
	if f.os != "" && !strings.EqualFold(t.OS, f.os) {
		return false
	}
	if f.group != "" && !strings.EqualFold(t.Group, f.group) {
		return false
	}
	for _, want := range f.tags {
		found := false
		for _, tag := range t.Tags {
			if strings.EqualFold(tag, want) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.connectivity == "online" && !t.Online {
		return false
	}
	if f.connectivity == "offline" && t.Online {
		return false
	}
	if f.lastScan != "" {
		switch {
		case f.lastScan == "never":
			if t.hasReport {
				return false
			}
		case f.lastScan == "scanned":
			if !t.hasReport {
				return false
			}
		case strings.HasPrefix(f.lastScan, "within:"):
			days, _ := strconv.Atoi(strings.TrimPrefix(f.lastScan, "within:"))
			if !t.hasReport || t.lastScanTime.Before(now.Add(-time.Duration(days)*24*time.Hour)) {
				return false
			}
		case strings.HasPrefix(f.lastScan, "older:"):
			days, _ := strconv.Atoi(strings.TrimPrefix(f.lastScan, "older:"))
			cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
			if t.hasReport && !t.lastScanTime.Before(cutoff) {
				return false
			}
		}
	}
	if f.severity != "" && t.sevRank < severityRank[f.severity] {
		return false
	}
	if f.scanStatus != "" && t.ScanStatus != f.scanStatus {
		return false
	}
	return true
}

func sortScanTargets(items []scanTarget, sortBy, order string) {
	desc := order == "desc"
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		cmp := strings.Compare(strings.ToLower(a.Host), strings.ToLower(b.Host))
		switch sortBy {
		case "findings":
			if a.Findings != b.Findings {
				if a.Findings < b.Findings {
					cmp = -1
				} else {
					cmp = 1
				}
			}
		case "last_scan":
			if !a.lastScanTime.Equal(b.lastScanTime) {
				if a.lastScanTime.Before(b.lastScanTime) {
					cmp = -1
				} else {
					cmp = 1
				}
			}
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func targetFacets(items []scanTarget) scanTargetFacets {
	countOS := map[string]int{}
	countGroup := map[string]int{}
	countTag := map[string]int{}
	countStatus := map[string]int{}
	for _, t := range items {
		osName := t.OS
		if osName == "" {
			osName = "Unknown"
		}
		countOS[osName]++
		countGroup[t.Group]++
		for _, tag := range t.Tags {
			countTag[tag]++
		}
		countStatus[t.ScanStatus]++
	}
	facets := func(m map[string]int) []targetFacet {
		out := make([]targetFacet, 0, len(m))
		for k, v := range m {
			out = append(out, targetFacet{Value: k, Count: v})
		}
		sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value) })
		return out
	}
	return scanTargetFacets{
		OS:           facets(countOS),
		Groups:       facets(countGroup),
		Tags:         facets(countTag),
		ScanStatuses: facets(countStatus),
	}
}

func (s *Server) handleScanTargets(w http.ResponseWriter, r *http.Request) {
	filter, err := parseScanTargetFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	items, err := s.allScanTargets(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	now := s.opts.Now()
	filtered := make([]scanTarget, 0, len(items))
	for _, t := range items {
		if targetMatches(t, filter, now) {
			filtered = append(filtered, t)
		}
	}
	sortScanTargets(filtered, filter.sortBy, filter.order)
	if r.URL.Query().Get("ids_only") == "1" || strings.EqualFold(r.URL.Query().Get("ids_only"), "true") {
		ids := make([]string, 0, len(filtered))
		for _, t := range filtered {
			ids = append(ids, t.AgentID)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ids": ids, "total": len(ids)})
		return
	}
	total := len(filtered)
	pages := 0
	if total > 0 {
		pages = (total + filter.pageSize - 1) / filter.pageSize
	}
	start := (filter.page - 1) * filter.pageSize
	if start > total {
		start = total
	}
	end := start + filter.pageSize
	if end > total {
		end = total
	}
	pageItems := filtered[start:end]
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     pageItems,
		"total":     total,
		"all_total": len(items),
		"page":      filter.page,
		"page_size": filter.pageSize,
		"pages":     pages,
		"facets":    targetFacets(items),
	})
}

func decodeAgentIDs(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]string, error) {
	var body struct {
		AgentIDs []string `json:"agent_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes)).Decode(&body); err != nil {
		return nil, fmt.Errorf("request body is not valid JSON")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(body.AgentIDs))
	for _, raw := range body.AgentIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func (s *Server) handleScanTargetSummary(w http.ResponseWriter, r *http.Request) {
	ids, err := decodeAgentIDs(w, r, 2<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if len(ids) > 10000 {
		writeError(w, http.StatusBadRequest, "too_many_targets", "at most 10,000 endpoints can be summarised in one request")
		return
	}
	items, err := s.allScanTargets(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	byID := make(map[string]scanTarget, len(items))
	for _, t := range items {
		byID[t.AgentID] = t
	}
	out := struct {
		Total          int      `json:"total"`
		Online         int      `json:"online"`
		Offline        int      `json:"offline"`
		Scanning       int      `json:"scanning"`
		Queued         int      `json:"queued"`
		Failed         int      `json:"failed"`
		NeverScanned   int      `json:"never_scanned"`
		WithFindings   int      `json:"with_findings"`
		Critical       int      `json:"critical"`
		High           int      `json:"high"`
		CriticalOrHigh int      `json:"critical_or_high"`
		Unavailable    int      `json:"unavailable"`
		SampleHosts    []string `json:"sample_hosts"`
	}{SampleHosts: []string{}}
	for _, id := range ids {
		t, ok := byID[id]
		if !ok {
			out.Unavailable++
			continue
		}
		out.Total++
		if t.Online {
			out.Online++
		} else {
			out.Offline++
		}
		switch t.ScanStatus {
		case "scanning":
			out.Scanning++
		case "queued":
			out.Queued++
		case "failed":
			out.Failed++
		case "never":
			out.NeverScanned++
		}
		if t.Findings > 0 {
			out.WithFindings++
		}
		if t.Critical > 0 {
			out.Critical++
		}
		if t.High > 0 {
			out.High++
		}
		if t.Critical > 0 || t.High > 0 {
			out.CriticalOrHigh++
		}
		if len(out.SampleHosts) < 12 {
			out.SampleHosts = append(out.SampleHosts, t.Host)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleQueueScanBatch(w http.ResponseWriter, r *http.Request) {
	ids, err := decodeAgentIDs(w, r, 2<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "agent_ids must contain at least one endpoint")
		return
	}
	if len(ids) > 10000 {
		writeError(w, http.StatusBadRequest, "too_many_targets", "at most 10,000 endpoints can be queued in one request")
		return
	}
	results := s.fleet.QueueScans(r.Context(), ids)
	type accepted struct {
		AgentID string `json:"agent_id"`
		TaskID  string `json:"task_id"`
		Created bool   `json:"created"`
	}
	type failed struct {
		AgentID string `json:"agent_id"`
		Message string `json:"message"`
	}
	resp := struct {
		Accepted       []accepted `json:"accepted"`
		Errors         []failed   `json:"errors"`
		Created        int        `json:"created"`
		AlreadyPending int        `json:"already_pending"`
		Failed         int        `json:"failed"`
	}{Accepted: []accepted{}, Errors: []failed{}}
	for _, result := range results {
		if result.Err != nil {
			msg := result.Err.Error()
			switch {
			case errors.Is(result.Err, fleet.ErrNotFound):
				msg = "no such agent"
			case errors.Is(result.Err, fleet.ErrRevoked):
				msg = "this endpoint was revoked; it cannot be asked to scan"
			}
			resp.Errors = append(resp.Errors, failed{AgentID: result.AgentID, Message: msg})
			resp.Failed++
			continue
		}
		resp.Accepted = append(resp.Accepted, accepted{AgentID: result.AgentID, TaskID: result.Task.ID, Created: result.Created})
		if result.Created {
			resp.Created++
			if s.presence != nil {
				s.presence.notify(result.AgentID, result.Task)
			}
			s.syncAgentTaskJobs(r.Context(), result.AgentID, result.Task.ID)
		} else {
			resp.AlreadyPending++
		}
	}
	s.log.Info("agent scan batch queued", "requested", len(ids), "created", resp.Created,
		"already_pending", resp.AlreadyPending, "failed", resp.Failed, "remote", s.clientIP(r))
	s.audit(r, "agent.scan_batch_requested", fmt.Sprintf("%d endpoints", len(ids)),
		fmt.Sprintf("created=%d already_pending=%d failed=%d", resp.Created, resp.AlreadyPending, resp.Failed))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAgentTaskStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TaskIDs []string `json:"task_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(body.TaskIDs))
	for _, raw := range body.TaskIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) > 10000 {
		writeError(w, http.StatusBadRequest, "too_many_tasks", "at most 10,000 tasks can be checked in one request")
		return
	}
	type item struct {
		AgentID  string `json:"agent_id"`
		Host     string `json:"host"`
		OS       string `json:"os,omitempty"`
		Online   bool   `json:"online"`
		Watching bool   `json:"watching"`
		State    string `json:"state"`
		Phase    string `json:"phase,omitempty"`
		Percent  int    `json:"percent,omitempty"`
		TaskID   string `json:"task_id"`
		Status   string `json:"status"`
		ReportID string `json:"report_id,omitempty"`
		Note     string `json:"note,omitempty"`
	}
	out := make([]item, 0, len(ids))
	now := s.opts.Now()
	for _, id := range ids {
		var (
			taskID, agentID, taskStatus, reportID, note string
			phase                                       string
			percent                                     int
			host, osName                                string
			state                                       string
			lastSeen                                    sql.NullString
			revoked                                     int
		)
		err := s.store.DB().QueryRowContext(r.Context(), `SELECT t.id, t.agent_id, t.status, COALESCE(t.report_id,''), COALESCE(t.note,''),
			a.host, a.os, a.state, a.phase, a.percent, a.last_seen, a.revoked
			FROM agent_tasks t JOIN agents a ON a.id = t.agent_id WHERE t.id = ?`, id).
			Scan(&taskID, &agentID, &taskStatus, &reportID, &note, &host, &osName, &state, &phase, &percent, &lastSeen, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "agent_error", err.Error())
			return
		}
		watching := s.presence != nil && s.presence.online(agentID)
		lastSeenTime := time.Time{}
		if lastSeen.Valid {
			lastSeenTime, _ = time.Parse(time.RFC3339, lastSeen.String)
		}
		online := revoked == 0 && (watching || (!lastSeenTime.IsZero() && now.Sub(lastSeenTime) < fleet.ReachableWindow && (taskStatus == fleet.TaskRunning || state == fleet.StateScanning || state == fleet.StateReporting)))
		out = append(out, item{AgentID: agentID, Host: host, OS: osName, Online: online, Watching: watching,
			State: state, Phase: phase, Percent: percent, TaskID: taskID, Status: taskStatus, ReportID: reportID, Note: note})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}
