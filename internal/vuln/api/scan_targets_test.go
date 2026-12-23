package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

type seededTarget struct {
	id         string
	host       string
	group      string
	env        string
	scanned    bool
	complete   bool
	never      bool
	taskStatus string
	online     bool
	findings   int
	critical   int
	high       int
	medium     int
	low        int
}

func seedScanTargets(t *testing.T, srv *Server, targets []seededTarget) {
	t.Helper()
	db := srv.store.DB()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	recent := now.Add(-time.Hour).Format(time.RFC3339)
	old := now.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	for i, target := range targets {
		id := target.id
		if id == "" {
			id = fmt.Sprintf("AGT-%06d", i)
		}
		host := target.host
		if host == "" {
			host = fmt.Sprintf("host-%06d", i)
		}
		osName := "Ubuntu"
		osVersion := "24.04"
		if i%3 == 1 {
			osName = "Windows 11 Pro"
			osVersion = "23H2"
		} else if i%3 == 2 {
			osName = "Debian GNU/Linux"
			osVersion = "13"
		}
		// Stagger last_seen: online targets are kept online through a held claim
		// waiter below, everything else is old enough to be offline.
		lastSeen := old
		state := "idle"
		if target.taskStatus == "running" {
			state = "scanning"
			lastSeen = recent
		}
		if target.online {
			lastSeen = recent
		}
		if _, err := tx.Exec(`INSERT INTO agents
			(id, host, os, version, token_hash, state, phase, percent, message, findings, last_report_id, enrolled_at, last_seen, revoked)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)`,
			id, host, osName, "0.4.31", "hash-"+id, state, "idle", 100, "", target.findings,
			"", now.Add(-30*24*time.Hour).Format(time.RFC3339), lastSeen); err != nil {
			t.Fatalf("insert agent: %v", err)
		}
		finished := recent
		if i%2 == 0 {
			finished = old
		}
		if target.never || (!target.scanned && !target.complete && target.taskStatus == "") {
			// No report row.
		} else {
			completeState := 1
			if !target.complete {
				completeState = 0
			}
			if !target.scanned && target.never {
				completeState = -1
			}
			if _, err := tx.Exec(`INSERT INTO read_model_hosts
				(host, report_id, started_at, finished_at, tool_version, mode, os, os_version, arch, complete_state,
				 summary_json, packages_json, updated_at, asset_findings, asset_actionable, asset_critical, asset_high, asset_kev,
				 severity_critical, severity_high, severity_medium, severity_low)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				host, "SCAN-"+id, finished, finished, "0.4.31", "local", osName, osVersion, "amd64", completeState,
				"{}", "[]", now.Format(time.RFC3339), target.findings, target.findings, target.critical, target.high, 0,
				target.critical, target.high, target.medium, target.low); err != nil {
				t.Fatalf("insert read model host: %v", err)
			}
		}
		if target.group != "" || target.env != "" {
			group := target.group
			if group == "" {
				group = "Development"
			}
			if _, err := tx.Exec(`INSERT INTO asset_owners
				(asset, team, environment, service, criticality, exposure, status, source, updated_at)
				VALUES (?,?,?,?,?,?,?,?,?)`,
				host, group, target.env, "web", "high", "internal", "owned", "manual", now.Format(time.RFC3339)); err != nil {
				t.Fatalf("insert ownership: %v", err)
			}
		}
		if target.taskStatus != "" {
			status := target.taskStatus
			requested := now.Add(-2 * time.Hour).Format(time.RFC3339)
			started := any(nil)
			finishedAt := any(nil)
			if status == "running" {
				started = requested
			}
			if status == "failed" {
				started = requested
				finishedAt = recent
			}
			if _, err := tx.Exec(`INSERT INTO agent_tasks
				(id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id, attempts)
				VALUES (?,?,?,?,?,?,?,?,?,?)`,
				"TASK-"+id, id, "scan", status, requested, started, finishedAt, "", "", 0); err != nil {
				t.Fatalf("insert task: %v", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if target.online {
			id := target.id
			if id == "" {
				id = fmt.Sprintf("AGT-%06d", 0)
			}
			_ = id
		}
	}
}

func minimalTargets() []seededTarget {
	return []seededTarget{
		{id: "AGT-000001", host: "web-01", group: "Development", env: "production", scanned: true, complete: true, online: true, findings: 5, critical: 1, high: 2},
		{id: "AGT-000002", host: "web-02", group: "Infrastructure", env: "staging", scanned: true, complete: true, online: false, findings: 1, high: 1},
		{id: "AGT-000003", host: "db-01", group: "Development", env: "production", never: true, online: true},
		{id: "AGT-000004", host: "db-02", group: "Infrastructure", env: "production", scanned: true, complete: false, taskStatus: "failed", findings: 2, high: 1},
		{id: "AGT-000005", host: "192.168.65.50", scanned: true, complete: true, online: false, findings: 0},
		{id: "AGT-000006", host: "win-01", group: "Development", env: "staging", scanned: true, complete: true, online: false, findings: 3, high: 1, medium: 1},
		{id: "AGT-000007", host: "win-02", never: true, online: false},
		{id: "AGT-000008", host: "win-03", taskStatus: "queued", never: true, online: false},
		{id: "AGT-000009", host: "win-04", taskStatus: "running", never: true, online: true},
		{id: "AGT-000010", host: "win-05", scanned: true, complete: false, taskStatus: "failed", findings: 1, critical: 1},
	}
}

func TestScanTargetsFilteringSortingSummaryAndQueue(t *testing.T) {
	srv := fleetServer(t)
	seedScanTargets(t, srv, minimalTargets())
	h := srv.Handler()
	// Mark a few endpoints reachable exactly as the claim loop does.
	for _, id := range []string{"AGT-000001", "AGT-000003", "AGT-000009"} {
		w := srv.presence.register(id)
		t.Cleanup(func() { srv.presence.cancel(id, w) })
	}

	var all struct {
		Items    []scanTarget     `json:"items"`
		Total    int              `json:"total"`
		Pages    int              `json:"pages"`
		AllTotal int              `json:"all_total"`
		Facets   scanTargetFacets `json:"facets"`
	}
	if rec := dashGet(t, h, "/api/scan-targets?page_size=200", &all); rec.Code != 200 {
		t.Fatalf("targets = %d: %s", rec.Code, rec.Body.String())
	}
	if all.Total != 10 || all.AllTotal != 10 || all.Pages != 1 {
		t.Fatalf("all targets = %+v", all)
	}
	if len(all.Facets.Groups) == 0 || len(all.Facets.OS) == 0 || len(all.Facets.ScanStatuses) == 0 {
		t.Fatalf("facets missing: %+v", all.Facets)
	}

	check := func(query string, want int) []scanTarget {
		t.Helper()
		var out struct {
			Items []scanTarget `json:"items"`
			Total int          `json:"total"`
		}
		if rec := dashGet(t, h, "/api/scan-targets?page_size=200&"+query, &out); rec.Code != 200 {
			t.Fatalf("%s = %d: %s", query, rec.Code, rec.Body.String())
		}
		if out.Total != want || len(out.Items) != want {
			t.Fatalf("%s total = %d items=%d, want %d", query, out.Total, len(out.Items), want)
		}
		return out.Items
	}
	check("q=web-01", 1)
	check("q=192.168.65.50", 1)
	check("os=Windows+11+Pro", 3)
	check("group=Development", 3)
	check("tag=environment:production", 3)
	check("connectivity=online", 3)
	check("connectivity=offline", 7)
	check("last_scan=never", 4)
	check("last_scan=scanned", 6)
	check("scan_status=failed", 2)
	check("scan_status=queued", 1)
	check("scan_status=scanning", 1)
	check("scan_status=never", 2)
	if got := check("severity=high", 5); got[0].Host == "" {
		t.Fatal("expected items")
	}
	check("severity=critical", 2)
	check("last_scan=within:7", 4) // seeded recent finished timestamps
	check("last_scan=older:7", 6)  // old scans and never-scanned

	// Sorting by findings count descending and hostname ascending.
	var sorted struct {
		Items []scanTarget `json:"items"`
	}
	dashGet(t, h, "/api/scan-targets?sort=findings&order=desc&page_size=200", &sorted)
	if sorted.Items[0].Host != "web-01" {
		t.Fatalf("findings sort first = %+v", sorted.Items[0])
	}
	dashGet(t, h, "/api/scan-targets?sort=hostname&order=asc&page_size=200", &sorted)
	var hosts []string
	for _, it := range sorted.Items {
		hosts = append(hosts, strings.ToLower(it.Host))
	}
	if !sort.StringsAreSorted(hosts) {
		t.Fatalf("hostname sort not sorted: %v", hosts)
	}

	// Pagination returns one page while ids_only returns all matching IDs.
	var page struct {
		Items    []scanTarget `json:"items"`
		Total    int          `json:"total"`
		Pages    int          `json:"pages"`
		PageSize int          `json:"page_size"`
	}
	dashGet(t, h, "/api/scan-targets?page=2&page_size=3", &page)
	if len(page.Items) != 3 || page.Total != 10 || page.Pages != 4 || page.PageSize != 3 {
		t.Fatalf("page = %+v", page)
	}
	var ids struct {
		IDs   []string `json:"ids"`
		Total int      `json:"total"`
	}
	dashGet(t, h, "/api/scan-targets?group=Development&ids_only=1", &ids)
	if len(ids.IDs) != 3 || ids.Total != 3 {
		t.Fatalf("ids_only = %+v", ids)
	}

	// Summary reports selected endpoints independently from the visible page.
	body := `{"agent_ids":["AGT-000001","AGT-000003","AGT-000004","AGT-000009","AGT-999999"]}`
	var summary struct {
		Total          int      `json:"total"`
		Online         int      `json:"online"`
		Offline        int      `json:"offline"`
		Scanning       int      `json:"scanning"`
		Queued         int      `json:"queued"`
		Failed         int      `json:"failed"`
		NeverScanned   int      `json:"never_scanned"`
		WithFindings   int      `json:"with_findings"`
		CriticalOrHigh int      `json:"critical_or_high"`
		Unavailable    int      `json:"unavailable"`
		SampleHosts    []string `json:"sample_hosts"`
	}
	if rec := request(t, h, "POST", "/api/scan-targets/summary", body, dash()); rec.Code != 200 {
		t.Fatalf("summary = %d: %s", rec.Code, rec.Body.String())
	} else if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Total != 4 || summary.Unavailable != 1 || summary.Online != 3 || summary.Offline != 1 ||
		summary.Scanning != 1 || summary.Failed != 1 || summary.NeverScanned != 1 ||
		summary.WithFindings != 2 || summary.CriticalOrHigh != 2 || len(summary.SampleHosts) == 0 {
		t.Fatalf("summary = %+v", summary)
	}

	// A batch request queues in one call, deduplicates the input and returns the
	// existing pending task instead of stacking a second scan job.
	batchBody := `{"agent_ids":["AGT-000001","AGT-000001","AGT-000003","AGT-000009","AGT-999999"]}`
	rec := request(t, h, "POST", "/api/agents/scan-batch", batchBody, dash())
	if rec.Code != 200 {
		t.Fatalf("batch = %d: %s", rec.Code, rec.Body.String())
	}
	var batch struct {
		Accepted []struct {
			AgentID string `json:"agent_id"`
			TaskID  string `json:"task_id"`
			Created bool   `json:"created"`
		} `json:"accepted"`
		Errors []struct {
			AgentID string `json:"agent_id"`
			Message string `json:"message"`
		} `json:"errors"`
		Created        int `json:"created"`
		AlreadyPending int `json:"already_pending"`
		Failed         int `json:"failed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batch); err != nil {
		t.Fatal(err)
	}
	// AGT-000009 already has a running task, so it is acknowledged without a
	// duplicate insert. AGT-999999 is an explicit per-target error.
	if len(batch.Accepted) != 3 || batch.Created != 2 || batch.AlreadyPending != 1 || batch.Failed != 1 || len(batch.Errors) != 1 {
		t.Fatalf("batch = %+v", batch)
	}
	var taskCount int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE agent_id='AGT-000001' AND kind='scan'`).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if taskCount != 1 {
		t.Fatalf("duplicate scan job created: %d tasks", taskCount)
	}
	// Repeating the batch does not create a second pending task either.
	rec = request(t, h, "POST", "/api/agents/scan-batch", `{"agent_ids":["AGT-000001"]}`, dash())
	var second struct {
		Created        int `json:"created"`
		AlreadyPending int `json:"already_pending"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &second)
	if rec.Code != 200 || second.Created != 0 || second.AlreadyPending != 1 {
		t.Fatalf("second batch = %d %s", rec.Code, rec.Body.String())
	}

	// Batch status returns compact task rows for a large queued selection.
	var status struct {
		Items []struct {
			AgentID string `json:"agent_id"`
			TaskID  string `json:"task_id"`
			Status  string `json:"status"`
		} `json:"items"`
	}
	statusBody := `{"task_ids":["` + batch.Accepted[0].TaskID + `","TASK-AGT-000009"]}`
	rec = request(t, h, "POST", "/api/agents/scan-status", statusBody, dash())
	if rec.Code != 200 {
		t.Fatalf("scan-status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Items) != 2 || status.Items[0].TaskID != batch.Accepted[0].TaskID || status.Items[0].Status != "queued" || status.Items[1].Status != "running" {
		t.Fatalf("scan-status = %+v", status)
	}

	// Invalid filters are rejected explicitly.
	for _, query := range []string{"connectivity=maybe", "severity=bogus", "scan_status=nope", "last_scan=within:0", "sort=nope", "page=0", "page_size=999"} {
		if rec := request(t, h, "GET", "/api/scan-targets?"+query, "", dash()); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400", query, rec.Code)
		}
	}
	// Batch is a write permission: an unauthenticated request is refused.
	if rec := request(t, h, "POST", "/api/agents/scan-batch", `{"agent_ids":["AGT-000001"]}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated batch = %d, want 401", rec.Code)
	}
}

func TestScanTargetsScalePaginationAndSelection(t *testing.T) {
	for _, n := range []int{300, 1000, 10000} {
		t.Run(fmt.Sprintf("assets_%d", n), func(t *testing.T) {
			srv := fleetServer(t)
			targets := make([]seededTarget, 0, n)
			for i := 0; i < n; i++ {
				target := seededTarget{id: fmt.Sprintf("AGT-%06d", i), host: fmt.Sprintf("host-%06d", i)}
				switch i % 10 {
				case 0, 1, 2, 3:
					target.scanned, target.complete = true, true
					target.findings, target.critical = 1, 1
				case 4, 5:
					target.scanned, target.complete, target.taskStatus = true, false, "failed"
				case 6, 7:
					target.never = true
				case 8:
					target.taskStatus = "queued"
				case 9:
					target.taskStatus = "running"
				}
				if i%4 == 0 {
					target.group = "Development"
					target.env = "production"
				}
				targets = append(targets, target)
			}
			seedScanTargets(t, srv, targets)
			h := srv.Handler()
			var res struct {
				Items    []scanTarget `json:"items"`
				Total    int          `json:"total"`
				AllTotal int          `json:"all_total"`
				Pages    int          `json:"pages"`
				Page     int          `json:"page"`
				PageSize int          `json:"page_size"`
			}
			rec := dashGet(t, h, "/api/scan-targets?page=2&page_size=50&sort=hostname", &res)
			if rec.Code != 200 || res.Total != n || res.AllTotal != n || res.Pages != (n+49)/50 || len(res.Items) != 50 {
				t.Fatalf("n=%d response code=%d total=%d all=%d pages=%d items=%d", n, rec.Code, res.Total, res.AllTotal, res.Pages, len(res.Items))
			}
			var ids struct {
				IDs   []string `json:"ids"`
				Total int      `json:"total"`
			}
			rec = dashGet(t, h, "/api/scan-targets?ids_only=1&group=Development", &ids)
			if rec.Code != 200 || ids.Total != n/4 || len(ids.IDs) != n/4 {
				t.Fatalf("n=%d ids_only = %d total=%d len=%d want=%d", n, rec.Code, ids.Total, len(ids.IDs), n/4)
			}
			// Enforce that the first page's data does not leak into selection of
			// all filtered results: request total for failed scans across all pages.
			var failed struct {
				Total int `json:"total"`
			}
			dashGet(t, h, "/api/scan-targets?scan_status=failed&page_size=10", &failed)
			if failed.Total != n/5 {
				t.Fatalf("n=%d failed total=%d want=%d", n, failed.Total, n/5)
			}
		})
	}
}
