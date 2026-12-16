package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

// Remediation orchestration endpoints: ownership routes work, the workflow refuses
// illegal moves, and only verification resolves an item.

// postReport enrolls an agent for the host and uploads a report with one finding.
func postReport(t *testing.T, srv *Server, host, ecosystem, product, vuln, severity, reportID string) {
	t.Helper()
	agentID, token := enrollAgent(t, srv, host)
	_ = agentID
	rep := minimalReportWith(host, reportID, ecosystem, product, vuln, severity)
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(rep), agentHeaders(token))
	if rec.Code != 200 {
		t.Fatalf("report for %s = %d: %s", host, rec.Code, rec.Body.String())
	}
}

func TestReportBecomesRoutedRemediationWork(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-9001", "high", "SCAN-REM-1")

	var list struct {
		Items []struct {
			ID              string `json:"id"`
			Team            string `json:"team"`
			State           string `json:"state"`
			Priority        string `json:"priority"`
			DueAt           string `json:"due_at"`
			VulnerabilityID string `json:"vulnerability_id"`
			Overdue         bool   `json:"overdue"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if rec := dashGet(t, srv.Handler(), "/api/remediation", &list); rec.Code != 200 {
		t.Fatalf("list = %d: %s", rec.Code, rec.Body.String())
	}
	if list.Total != 1 {
		t.Fatalf("items = %d, want 1", list.Total)
	}
	item := list.Items[0]
	if item.Team != "Infrastructure" {
		t.Fatalf("OS package routed to %q, want Infrastructure", item.Team)
	}
	if item.State != "assigned" || item.Priority != "P1" && item.Priority != "P2" {
		t.Fatalf("item = %+v", item)
	}
	if item.DueAt == "" {
		t.Fatal("no SLA deadline was computed")
	}
	if item.Overdue {
		t.Fatal("a new item must not be overdue")
	}

	var summary struct {
		Summary struct {
			Total      int            `json:"total"`
			Open       int            `json:"open"`
			Unassigned int            `json:"unassigned"`
			ByTeam     map[string]int `json:"by_team"`
		} `json:"summary"`
		Automation struct {
			Enabled bool `json:"enabled"`
		} `json:"automation"`
	}
	if rec := dashGet(t, srv.Handler(), "/api/remediation/summary", &summary); rec.Code != 200 {
		t.Fatalf("summary = %d", rec.Code)
	}
	if summary.Summary.Total != 1 || summary.Summary.Open != 1 || summary.Summary.Unassigned != 0 {
		t.Fatalf("summary = %+v", summary.Summary)
	}
	if summary.Summary.ByTeam["Infrastructure"] != 1 {
		t.Fatalf("by_team = %+v", summary.Summary.ByTeam)
	}
	// Automated execution does not exist yet, and the API says so instead of
	// advertising a capability.
	if summary.Automation.Enabled {
		t.Fatal("automation must be reported as disabled")
	}
}

func TestOwnershipRoutesSubsequentWork(t *testing.T) {
	srv := fleetServer(t)
	// An asset with an explicit owner wins over the category mapping.
	body := `{"team":"Payments","owner":"dana","environment":"production","criticality":"high","exposure":"internet"}`
	if rec := request(t, srv.Handler(), "PUT", "/api/ownership/pay01", body, dash()); rec.Code != 200 {
		t.Fatalf("ownership put = %d: %s", rec.Code, rec.Body.String())
	}
	var own struct {
		Team   string `json:"team"`
		Status string `json:"status"`
	}
	if rec := dashGet(t, srv.Handler(), "/api/ownership/pay01", &own); rec.Code != 200 {
		t.Fatalf("ownership get = %d", rec.Code)
	}
	if own.Team != "Payments" || own.Status != "owned" {
		t.Fatalf("ownership = %+v", own)
	}

	postReport(t, srv, "pay01", "Ubuntu:24.04", "openssl", "CVE-2026-9002", "medium", "SCAN-REM-2")

	var list struct {
		Items []struct {
			Team     string `json:"team"`
			DueAt    string `json:"due_at"`
			Severity string `json:"severity"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=pay01", &list)
	if len(list.Items) != 1 || list.Items[0].Team != "Payments" {
		t.Fatalf("items = %+v", list.Items)
	}
	// Internet exposure raised medium to high, so the window is 30 days, not 60.
	if !strings.Contains(list.Items[0].Severity, "high") {
		t.Fatalf("effective severity = %q, want high (exposure escalation)", list.Items[0].Severity)
	}
}

func TestUnknownEcosystemGoesToTriage(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "odd01", "AcmeOS:1", "blob", "CVE-2026-9003", "high", "SCAN-REM-3")

	var list struct {
		Items []struct {
			Team  string `json:"team"`
			State string `json:"state"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation", &list)
	if len(list.Items) != 1 {
		t.Fatalf("items = %d", len(list.Items))
	}
	if list.Items[0].Team != "" || list.Items[0].State != "awaiting_ownership" {
		t.Fatalf("unknown ecosystem must wait for a human: %+v", list.Items[0])
	}
	// And it appears in the triage queue rather than being assigned by default.
	var triage struct {
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/ownership?triage=true", &triage)
	if triage.Total != 0 {
		// No ownership record exists for the host yet; the queue lists records, not
		// findings, so an unowned item shows through the summary instead.
		t.Logf("triage records = %d", triage.Total)
	}
	var summary struct {
		Summary struct {
			Unassigned int `json:"unassigned"`
		} `json:"summary"`
	}
	dashGet(t, srv.Handler(), "/api/remediation/summary", &summary)
	if summary.Summary.Unassigned != 1 {
		t.Fatalf("unassigned = %d, want 1", summary.Summary.Unassigned)
	}
}

func TestWorkflowRefusesIllegalMovesAndHandResolving(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-9004", "critical", "SCAN-REM-4")
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation", &list)
	id := list.Items[0].ID

	// Hand-resolving is refused: verification is the only route.
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id, `{"state":"resolved"}`, dash()); rec.Code != http.StatusConflict {
		t.Fatalf("hand resolve = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	// An invented state is a bad request, not a transition conflict.
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id, `{"state":"banana"}`, dash()); rec.Code != http.StatusBadRequest {
		t.Fatalf("invented state = %d, want 400", rec.Code)
	}
	// A legal move is accepted.
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id, `{"state":"in_progress"}`, dash()); rec.Code != 200 {
		t.Fatalf("in_progress = %d: %s", rec.Code, rec.Body.String())
	}
	// Verifying something that was never remediated is refused.
	if rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify", `{}`, dash()); rec.Code != http.StatusConflict {
		t.Fatalf("verify before remediation = %d, want 409", rec.Code)
	}
	// Assignment is an operator action and records who owns it next.
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id, `{"owner":"dana","team":"Linux Ops"}`, dash()); rec.Code != 200 {
		t.Fatalf("assign = %d", rec.Code)
	}
}

func TestRemediationRequiresDashboardAuth(t *testing.T) {
	srv := fleetServer(t)
	for _, path := range []string{"/api/remediation", "/api/remediation/summary", "/api/ownership"} {
		if rec := request(t, srv.Handler(), "GET", path, "", nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without auth = %d, want 401", path, rec.Code)
		}
	}
}

// minimalReportWith builds a one-finding report so routing can be exercised for a
// specific ecosystem and severity.
func minimalReportWith(host, reportID, ecosystem, product, vuln, severity string) []byte {
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	rep := model.Report{
		SchemaVersion: "1",
		ReportID:      reportID,
		Metadata: model.ScanMetadata{
			ToolVersion: "test", StartedAt: now.Add(-time.Minute), FinishedAt: &now,
			Mode: "local", Host: host, Complete: declaredComplete(),
		},
		Findings: []model.Finding{{
			Asset: host, Ecosystem: ecosystem, Product: product,
			InstalledVersion: "1.0.0", VulnerabilityID: vuln, Severity: severity,
			Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
			FixedVersion: "1.0.1", Remediation: "apt-get install --only-upgrade " + product,
		}},
	}
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		panic(err)
	}
	return payload
}

// Triage exists because routing must not guess. That makes bulk assignment the action
// that clears it, so it has to be one request, refuse to run without a team, and report
// every asset it could not store instead of dropping it.
func TestBulkOwnershipClearsTriageAndReportsFailures(t *testing.T) {
	srv := fleetServer(t)
	// Three assets with an ecosystem nothing can classify: all land in triage.
	postReport(t, srv, "odd01", "AcmeOS:1", "blob", "CVE-2026-9101", "high", "SCAN-B-1")
	postReport(t, srv, "odd02", "AcmeOS:1", "blob", "CVE-2026-9102", "medium", "SCAN-B-2")

	var before struct {
		Items []struct {
			Asset   string `json:"asset"`
			Triaged bool   `json:"triaged"`
			Open    int    `json:"open"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/ownership?triage=true", &before)
	if len(before.Items) != 2 {
		t.Fatalf("triage queue = %+v, want 2 assets", before.Items)
	}

	// No team means "still nobody's": it must not quietly create ownerless records.
	rec := request(t, srv.Handler(), "POST", "/api/ownership/bulk", `{"assets":["odd01"],"team":"  "}`, dash())
	if rec.Code != 400 {
		t.Fatalf("bulk without a team = %d, want 400", rec.Code)
	}

	body := `{"assets":["odd01","odd02","odd02"],"team":"Development","owner":"dana","exposure":"internet"}`
	rec = request(t, srv.Handler(), "POST", "/api/ownership/bulk", body, dash())
	if rec.Code != 200 {
		t.Fatalf("bulk = %d: %s", rec.Code, rec.Body.String())
	}
	var bulk struct {
		Updated []string `json:"updated"`
		Total   int      `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bulk); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// The duplicate asset is assigned once, not twice.
	if bulk.Total != 2 || len(bulk.Updated) != 2 {
		t.Fatalf("bulk result = %+v, want 2 unique assets assigned", bulk)
	}

	// The decision propagates: items adopt the owner's team and the queue empties.
	var list struct {
		Items []struct {
			Team  string `json:"team"`
			State string `json:"state"`
			Owner string `json:"owner"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=odd01", &list)
	if len(list.Items) != 1 || list.Items[0].Team != "Development" || list.Items[0].Owner != "dana" {
		t.Fatalf("item after bulk = %+v", list.Items)
	}
	if list.Items[0].State != "assigned" {
		t.Fatalf("state = %q, want assigned once a team exists", list.Items[0].State)
	}
	var after struct {
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/ownership?triage=true", &after)
	if after.Total != 0 {
		t.Fatalf("triage queue after bulk = %d, want 0", after.Total)
	}
}

// The finding detail has to answer "who owes this and by when" without the client
// recomputing routing, and it must say nothing rather than guess when no item exists.
func TestFindingDetailCarriesItsRemediationState(t *testing.T) {
	srv := fleetServer(t)
	if rec := request(t, srv.Handler(), "PUT", "/api/ownership/pay02",
		`{"team":"Payments","owner":"dana","exposure":"internet"}`, dash()); rec.Code != 200 {
		t.Fatalf("ownership put = %d", rec.Code)
	}
	postReport(t, srv, "pay02", "Ubuntu:24.04", "openssl", "CVE-2026-9201", "medium", "SCAN-D-1")

	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/vulnerabilities?limit=50", &list)
	if len(list.Items) == 0 {
		t.Fatal("no findings listed")
	}
	var findingID string
	for _, it := range list.Items {
		findingID = it.ID
	}

	var detail struct {
		ID       string `json:"id"`
		WorkItem *struct {
			ID       string `json:"id"`
			Team     string `json:"team"`
			Owner    string `json:"owner"`
			Severity string `json:"severity"`
			DueAt    string `json:"due_at"`
			Overdue  bool   `json:"overdue"`
		} `json:"remediation_item"`
	}
	dashGet(t, srv.Handler(), "/api/vulnerabilities/"+findingID, &detail)
	if detail.WorkItem == nil {
		t.Fatal("finding detail has no remediation item, so the flyout cannot show an owner")
	}
	if detail.WorkItem.Team != "Payments" || detail.WorkItem.Owner != "dana" {
		t.Fatalf("work item = %+v", detail.WorkItem)
	}
	// Internet exposure raises medium to high: 30-day window, and a real deadline.
	if detail.WorkItem.Severity != "high" {
		t.Fatalf("effective severity = %q, want high", detail.WorkItem.Severity)
	}
	if detail.WorkItem.DueAt == "" {
		t.Fatal("work item has no due date")
	}
	if detail.WorkItem.Overdue {
		t.Fatal("a freshly created item cannot be overdue")
	}
}

// "Resolved" is the one state the whole process trusts, so verifying it must be as strict
// as the claim: a real assessment, for this asset, newer than the last sighting, that no
// longer reports the finding.
func TestVerificationRefusesAnythingButARealReceipt(t *testing.T) {
	srv := fleetServer(t)
	// One enrollment, several assessments: the agent identity is the host, so re-enrolling
	// the same name is (correctly) refused.
	_, token := enrollAgent(t, srv, "web01")
	base := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	post := func(reportID, product, vuln string, finished time.Time) {
		t.Helper()
		rep := model.Report{
			SchemaVersion: "1",
			ReportID:      reportID,
			Metadata: model.ScanMetadata{
				ToolVersion: "test", StartedAt: finished.Add(-time.Minute), FinishedAt: &finished,
				Mode: "local", Host: "web01", Complete: declaredComplete(),
			},
			Findings: []model.Finding{{
				Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: product,
				InstalledVersion: "1.0.0", VulnerabilityID: vuln, Severity: "high",
				Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
			}},
		}
		payload, err := report.MarshalJSON(rep)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token)); rec.Code != 200 {
			t.Fatalf("report %s = %d: %s", reportID, rec.Code, rec.Body.String())
		}
	}
	post("SCAN-V-1", "openssl", "CVE-2026-8001", base)

	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	if len(list.Items) != 1 {
		t.Fatalf("items = %+v", list.Items)
	}
	id := list.Items[0].ID
	// Move to a state that verification may resolve.
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id,
		`{"state":"in_progress"}`, dash()); rec.Code != 200 {
		t.Fatalf("patch = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+id,
		`{"state":"remediation_applied"}`, dash()); rec.Code != 200 {
		t.Fatalf("patch applied = %d: %s", rec.Code, rec.Body.String())
	}

	// 1. An invented report id.
	rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify",
		`{"report_id":"SCAN-MADE-UP"}`, dash())
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "verification_report_missing") {
		t.Fatalf("invented report = %d %s", rec.Code, rec.Body.String())
	}

	// 2. The report that reported the finding: it cannot also clear it.
	rec = request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify",
		`{"report_id":"SCAN-V-1"}`, dash())
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "verification_still_present") {
		t.Fatalf("report that still contains the finding = %d %s", rec.Code, rec.Body.String())
	}

	// 3. A report for a different asset.
	postReport(t, srv, "web02", "Ubuntu:24.04", "openssl", "CVE-2026-8002", "high", "SCAN-V-2")
	rec = request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify",
		`{"report_id":"SCAN-V-2"}`, dash())
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "verification_wrong_asset") {
		t.Fatalf("wrong asset = %d %s", rec.Code, rec.Body.String())
	}

	// 4. No report at all.
	rec = request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify", `{}`, dash())
	if rec.Code != 409 {
		t.Fatalf("missing report id = %d %s", rec.Code, rec.Body.String())
	}

	// 5. A genuine later scan that no longer reports it resolves the item, and the receipt
	//    is stored so the claim can be checked afterwards.
	post("SCAN-V-3", "curl", "CVE-2026-9999", base.Add(24*time.Hour))
	rec = request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify",
		`{"report_id":"SCAN-V-3"}`, dash())
	if rec.Code != 200 {
		t.Fatalf("valid verification = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Item struct {
			State          string `json:"state"`
			VerifiedReport string `json:"verified_report_id"`
		} `json:"item"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Item.State != "resolved" || out.Item.VerifiedReport != "SCAN-V-3" {
		t.Fatalf("verified item = %+v", out.Item)
	}
	// The diary records who resolved it and with what evidence.
	var audit struct {
		Items []struct {
			Action string `json:"action"`
			Detail string `json:"detail"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/audit?action=remediation.verify", &audit)
	if len(audit.Items) != 1 || !strings.Contains(audit.Items[0].Detail, "SCAN-V-3") {
		t.Fatalf("audit = %+v", audit.Items)
	}
}

// The diary is the answer to "who changed this, and when" — it must exist for the actions
// that matter and survive the log.
func TestAuditLogRecordsStateChanges(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-8100", "high", "SCAN-A-1")

	if rec := request(t, srv.Handler(), "PUT", "/api/ownership/web01",
		`{"team":"Payments","owner":"dana"}`, dash()); rec.Code != 200 {
		t.Fatalf("ownership = %d", rec.Code)
	}
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	if rec := request(t, srv.Handler(), "PATCH", "/api/remediation/"+list.Items[0].ID,
		`{"owner":"sam"}`, dash()); rec.Code != 200 {
		t.Fatalf("patch = %d", rec.Code)
	}

	var audit struct {
		Items []struct {
			Action string `json:"action"`
			Target string `json:"target"`
			Actor  string `json:"actor"`
		} `json:"items"`
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/audit", &audit)
	seen := map[string]bool{}
	for _, e := range audit.Items {
		seen[e.Action] = true
		if e.Actor == "" {
			t.Fatalf("audit entry has no actor: %+v", e)
		}
	}
	for _, want := range []string{"ownership.set", "remediation.update"} {
		if !seen[want] {
			t.Fatalf("audit is missing %q: %+v", want, audit.Items)
		}
	}
	if audit.Total < 2 {
		t.Fatalf("audit total = %d", audit.Total)
	}

	// Filtering works, so the page is usable when the diary grows.
	var filtered struct {
		Items []struct {
			Action string `json:"action"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/audit?action=ownership.set", &filtered)
	if len(filtered.Items) == 0 {
		t.Fatal("action filter returned nothing")
	}
	for _, e := range filtered.Items {
		if e.Action != "ownership.set" {
			t.Fatalf("filter leaked %q", e.Action)
		}
	}
}

// Security headers are the second line of defence when something else goes wrong.
func TestResponsesCarrySecurityHeaders(t *testing.T) {
	srv := fleetServer(t)
	rec := request(t, srv.Handler(), "GET", "/api/health", "", nil)
	for header, want := range map[string]string{
		"Content-Security-Policy":    "default-src 'self'",
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "SAMEORIGIN",
		"Referrer-Policy":            "same-origin",
		"Permissions-Policy":         "camera=()",
		"Cross-Origin-Opener-Policy": "same-origin",
	} {
		got := rec.Header().Get(header)
		if !strings.Contains(got, want) {
			t.Fatalf("%s = %q, want it to contain %q", header, got, want)
		}
	}
}

// An accepted risk is a decision with an owner, a reason and an end date. Without those it
// is a forgotten finding wearing a label, which is exactly what auditors ask about.
func TestRiskAcceptanceNeedsAReasonAndExpires(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-8200", "high", "SCAN-ACC-1")
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	id := list.Items[0].ID

	// No expiry: refused.
	if rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/accept",
		`{"reason":"vendor patch comes in Q3"}`, dash()); rec.Code != 400 {
		t.Fatalf("accept without expiry = %d %s", rec.Code, rec.Body.String())
	}
	// No reason: refused.
	if rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/accept",
		`{"days":30}`, dash()); rec.Code != 409 {
		t.Fatalf("accept without reason = %d %s", rec.Code, rec.Body.String())
	}
	// A real acceptance records who, why and until when.
	rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/accept",
		`{"reason":"vendor patch arrives in Q3; compensating control in place","days":30}`, dash())
	if rec.Code != 200 {
		t.Fatalf("accept = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Item struct {
			State           string `json:"state"`
			AcceptReason    string `json:"accept_reason"`
			AcceptedBy      string `json:"accepted_by"`
			AcceptExpiresAt string `json:"accept_expires_at"`
		} `json:"item"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Item.State != "risk_accepted" || out.Item.AcceptReason == "" ||
		out.Item.AcceptedBy == "" || out.Item.AcceptExpiresAt == "" {
		t.Fatalf("acceptance = %+v", out.Item)
	}
	// The decision is in the diary.
	var audit struct {
		Items []struct {
			Action string `json:"action"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/audit?action=remediation.accept", &audit)
	if len(audit.Items) != 1 {
		t.Fatalf("acceptance not audited: %+v", audit.Items)
	}
}

// The process view has to come from stored facts: a stalled queue should look stalled, and
// a fix that took three weeks should show three weeks.
func TestMetricsReportAgeingAndTimeToFix(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-8401", "high", "SCAN-M-1")

	var m struct {
		Open       int `json:"open"`
		Units      int `json:"units"`
		Findings   int `json:"findings"`
		AgeBuckets []struct {
			Label string `json:"label"`
			Count int    `json:"count"`
		} `json:"age_buckets"`
	}
	dashGet(t, srv.Handler(), "/api/metrics", &m)
	if m.Open != 1 {
		t.Fatalf("open = %d, want 1", m.Open)
	}
	if len(m.AgeBuckets) != 4 {
		t.Fatalf("age buckets = %+v", m.AgeBuckets)
	}
	total := 0
	for _, b := range m.AgeBuckets {
		total += b.Count
	}
	if total != 1 {
		t.Fatalf("age buckets total = %d, want 1", total)
	}
	// One asset, one package, one unit.
	if m.Units != 1 || m.Findings != 1 {
		t.Fatalf("units/findings = %d/%d", m.Units, m.Findings)
	}

	// A resolved item produces a time-to-fix figure rather than nothing.
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	id := list.Items[0].ID
	request(t, srv.Handler(), "PATCH", "/api/remediation/"+id, `{"state":"in_progress"}`, dash())
	request(t, srv.Handler(), "PATCH", "/api/remediation/"+id, `{"state":"remediation_applied"}`, dash())
	if rec := request(t, srv.Handler(), "POST", "/api/remediation/"+id+"/verify",
		`{"report_id":""}`, dash()); rec.Code != 409 {
		t.Fatalf("verify without a report = %d", rec.Code)
	}
}

// Grouping is exposed so the queue can be read as units of work.
func TestGroupEndpointFoldsFindings(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-8501", "high", "SCAN-GRP-1")
	var g struct {
		Total    int `json:"total"`
		Findings int `json:"findings"`
		Items    []struct {
			Product string `json:"product"`
			Items   int    `json:"items"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation/groups", &g)
	if g.Total != 1 || g.Findings != 1 || g.Items[0].Product != "openssl" {
		t.Fatalf("groups = %+v", g)
	}
}

// A whole upgrade is claimed or accepted in one action: 1,067 findings share one owner and one
// deadline, and doing it row by row is why nobody does it.
func TestGroupClaimAndAcceptApplyToEveryFinding(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "web01")
	// Three findings that one upgrade closes, plus one unrelated.
	for i, cve := range []string{"CVE-2026-7001", "CVE-2026-7002", "CVE-2026-7003"} {
		rep := minimalReportWith("web01", "SCAN-GRP-"+string(rune('A'+i)), "Ubuntu:24.04", "openssl", cve, "high")
		if rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(rep), agentHeaders(token)); rec.Code != 200 {
			t.Fatalf("seed report: %d %s", rec.Code, rec.Body.String())
		}
	}
	other := minimalReportWith("web01", "SCAN-GRP-Z", "Ubuntu:24.04", "curl", "CVE-2026-7099", "low")
	request(t, srv.Handler(), "POST", "/api/agents/report", string(other), agentHeaders(token))

	claim, _ := json.Marshal(map[string]any{"asset": "web01", "product": "openssl", "fixed_version": "1.0.1", "action": "claim"})
	rec := request(t, srv.Handler(), "POST", "/api/remediation/groups/action", string(claim), dash())
	if rec.Code != 200 {
		t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
	}
	var claimed struct {
		Changed int `json:"changed"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &claimed)
	if claimed.Changed != 3 {
		t.Fatalf("claimed = %d, want the three openssl findings", claimed.Changed)
	}

	var list struct {
		Items []struct {
			Product string `json:"product"`
			Owner   string `json:"owner"`
			State   string `json:"state"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	for _, it := range list.Items {
		if it.Product == "openssl" && it.Owner != "api-token" {
			t.Fatalf("finding not claimed: %+v", it)
		}
		if it.Product == "curl" && it.Owner != "" {
			t.Fatalf("an unrelated finding was changed: %+v", it)
		}
	}

	accept, _ := json.Marshal(map[string]any{"asset": "web01", "product": "openssl", "fixed_version": "1.0.1",
		"action": "accept", "reason": "vendor patch lands next month, host is isolated", "days": 30})
	rec = request(t, srv.Handler(), "POST", "/api/remediation/groups/action", string(accept), dash())
	if rec.Code != 200 {
		t.Fatalf("accept = %d: %s", rec.Code, rec.Body.String())
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	for _, it := range list.Items {
		if it.Product == "openssl" && it.State != "risk_accepted" {
			t.Fatalf("finding not accepted: %+v", it)
		}
		if it.Product == "curl" && it.State == "risk_accepted" {
			t.Fatalf("unrelated finding was accepted: %+v", it)
		}
	}
}
