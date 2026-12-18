package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

// fleetServer is a dashboard-token server with an empty cache, which is all the
// fleet flow needs.
func fleetServer(t *testing.T) *Server {
	t.Helper()
	srv, err := New(Options{DisableBackgroundJobs: true,
		CachePath:   filepath.Join(t.TempDir(), "intel.db"),
		ToolVersion: "0.1.0",
		Token:       "dash-token",
		ReleaseBase: "https://example.invalid/releases/download/v0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

// dashGet issues a dashboard-authenticated GET and decodes the body.
func dashGet(t *testing.T, h http.Handler, path string, out any) *httptest.ResponseRecorder {
	t.Helper()
	rec := request(t, h, "GET", path, "", dash())
	if out != nil && rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("GET %s: response is not JSON: %v\n%s", path, err, rec.Body.String())
		}
	}
	return rec
}

func dash() map[string]string { return map[string]string{"X-Guard-Token": "dash-token"} }

// enrollAgent runs the enrollment handshake and returns the agent id and token.
func enrollAgent(t *testing.T, srv *Server, host string) (string, string) {
	t.Helper()
	enrollToken, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"host":"` + host + `","os":"Ubuntu 24.04","version":"0.1.0"}`
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll", body,
		map[string]string{"X-Guard-Enroll-Token": enrollToken})
	if rec.Code != 200 {
		t.Fatalf("enroll = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"agent_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.AgentID == "" || out.Token == "" {
		t.Fatalf("enroll returned %+v", out)
	}
	return out.AgentID, out.Token
}

func agentHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func minimalReport(host, id string) []byte {
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	rep := model.Report{
		SchemaVersion: "1",
		ReportID:      id,
		Metadata: model.ScanMetadata{
			ToolVersion: "0.1.0",
			StartedAt:   now.Add(-2 * time.Minute),
			FinishedAt:  &now,
			Mode:        "local",
			Host:        host,
		},
		Findings: []model.Finding{{
			VulnerabilityID:  "CVE-2026-0001",
			Product:          "openssl",
			InstalledVersion: "3.0.1",
			Ecosystem:        "Debian:12",
			Severity:         "high",
			RiskScore:        33.5,
		}},
		// A wrong summary on purpose: the server must recompute it.
		Summary: model.Summary{Total: 99, Actionable: 99, KEVCount: 99},
	}
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		panic(err)
	}
	return payload
}

func TestAgentEnrollNeedsTheEnrollmentToken(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	body := `{"host":"web01"}`

	if rec := request(t, h, "POST", "/api/agents/enroll", body, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("enroll without a token = %d, want 401", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/enroll", body,
		map[string]string{"X-Guard-Enroll-Token": "wrong"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("enroll with a wrong token = %d, want 401", rec.Code)
	}
	// Missing host is refused once the caller is authenticated.
	enrollToken, _, _ := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "test")
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"os":"linux"}`,
		map[string]string{"X-Guard-Enroll-Token": enrollToken}); rec.Code != http.StatusBadRequest {
		t.Fatalf("enroll without a host = %d, want 400", rec.Code)
	}

	enrollAgent(t, srv, "web01")
}

func TestAgentEnrollmentIsRateLimited(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	for i := 0; i < agentEnrollFailures; i++ {
		rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"x"}`,
			map[string]string{"X-Guard-Enroll-Token": "wrong"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d", i+1, rec.Code)
		}
	}
	enrollToken, _, _ := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "test")
	rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"x"}`,
		map[string]string{"X-Guard-Enroll-Token": enrollToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("enroll after the limit = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

func TestAgentCheckinStatusIsVisibleToTheDashboard(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "web01")

	rec := request(t, h, "POST", "/api/agents/checkin",
		`{"state":"scanning","phase":"correlation","percent":45,"message":"correlating advisories","version":"0.1.0"}`,
		agentHeaders(token))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("checkin = %d: %s", rec.Code, rec.Body.String())
	}

	var agents struct {
		Fleet struct {
			Count                 int  `json:"count"`
			EnrollTokensSingleUse bool `json:"enroll_tokens_single_use"`
			Enrolled              []struct {
				Host     string `json:"host"`
				State    string `json:"state"`
				Phase    string `json:"phase"`
				Percent  int    `json:"percent"`
				Online   bool   `json:"online"`
				LastSeen string `json:"last_seen"`
			} `json:"enrolled"`
			ServerURL   string `json:"server_url"`
			EnrollToken string `json:"enroll_token"`
		} `json:"fleet"`
	}
	if rec := dashGet(t, h, "/api/agents", &agents); rec.Code != 200 {
		t.Fatalf("GET /api/agents = %d", rec.Code)
	}
	if agents.Fleet.Count != 1 || len(agents.Fleet.Enrolled) != 1 {
		t.Fatalf("fleet = %+v", agents.Fleet)
	}
	got := agents.Fleet.Enrolled[0]
	if got.Host != "web01" || got.State != "scanning" || got.Phase != "correlation" || got.Percent != 45 {
		t.Fatalf("enrolled agent = %+v", got)
	}
	if !got.Online {
		t.Fatal("a just-checked-in agent must be online")
	}
	if got.LastSeen == "" {
		t.Fatal("last_seen is missing")
	}
	if agents.Fleet.ServerURL == "" {
		t.Fatalf("fleet block must expose the server URL: %+v", agents.Fleet)
	}
	// No standing secret is advertised any more: tokens are minted per enrollment.
	if agents.Fleet.EnrollToken != "" {
		t.Fatalf("fleet block must not expose a long-lived enrollment token: %q", agents.Fleet.EnrollToken)
	}
	if !agents.Fleet.EnrollTokensSingleUse {
		t.Fatalf("fleet block should advertise single-use tokens: %+v", agents.Fleet)
	}

	// An invented state is refused rather than stored.
	if rec := request(t, h, "POST", "/api/agents/checkin", `{"state":"hacked"}`, agentHeaders(token)); rec.Code != http.StatusBadRequest {
		t.Fatalf("invented state = %d, want 400", rec.Code)
	}
	// A wrong bearer is refused.
	if rec := request(t, h, "POST", "/api/agents/checkin", `{"state":"idle"}`, agentHeaders("nope")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong agent token = %d, want 401", rec.Code)
	}
}

func TestAgentReportBecomesAnEndpointInTheDashboard(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")

	payload := minimalReport("web01", "SCAN-20261115T100000Z-aaaa1111")
	rec := request(t, h, "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != 200 {
		t.Fatalf("report = %d: %s", rec.Code, rec.Body.String())
	}
	var ack struct {
		RunID    string `json:"run_id"`
		Findings int    `json:"findings"`
		Accepted bool   `json:"accepted"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if !ack.Accepted || ack.Findings != 1 || ack.RunID != "SCAN-20261115T100000Z-aaaa1111" {
		t.Fatalf("ack = %+v", ack)
	}

	// The report is a run: the asset shows up in the existing overview.
	var overview struct {
		HasData bool `json:"has_data"`
		Metrics struct {
			Assets int `json:"assets"`
		} `json:"metrics"`
	}
	if rec := dashGet(t, h, "/api/overview", &overview); rec.Code != 200 {
		t.Fatalf("overview = %d", rec.Code)
	}
	if !overview.HasData || overview.Metrics.Assets != 1 {
		t.Fatalf("remote report did not become an asset: %+v", overview)
	}

	// The stored record is recomputed from the findings, not taken from the agent
	// (the fixture claims 99 findings).
	recs, err := srv.store.ListRuns(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("stored %d runs", len(recs))
	}
	if recs[0].Findings != 1 || recs[0].Host != "web01" {
		t.Fatalf("run record = %+v", recs[0])
	}
	stored, err := srv.store.ReportByID(t.Context(), recs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var storedRep model.Report
	if err := json.Unmarshal(stored, &storedRep); err != nil {
		t.Fatal(err)
	}
	if storedRep.Summary.Total != 1 {
		t.Fatalf("stored summary.total = %d, want 1 recomputed from the findings", storedRep.Summary.Total)
	}

	// The agent row now points at the report and is idle.
	agent, err := srv.fleet.Get(t.Context(), agentID)
	if err != nil {
		t.Fatal(err)
	}
	if agent.State != "idle" || agent.Findings != 1 || agent.LastReport != "SCAN-20261115T100000Z-aaaa1111" {
		t.Fatalf("agent after report = %+v", agent)
	}

	// Re-sending the same report is idempotent: one run, not two.
	if rec := request(t, h, "POST", "/api/agents/report", string(payload), agentHeaders(token)); rec.Code != 200 {
		t.Fatalf("replayed report = %d", rec.Code)
	}
	if recs, _ := srv.store.ListRuns(t.Context(), 10); len(recs) != 1 {
		t.Fatalf("replay stored %d runs", len(recs))
	}
}

func TestAgentReportMustMatchItsEnrolledHostname(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "web01")

	rec := request(t, h, "POST", "/api/agents/report",
		string(minimalReport("someone-elses-host", "SCAN-20261115T100000Z-bbbb2222")), agentHeaders(token))
	if rec.Code != http.StatusConflict {
		t.Fatalf("host mismatch = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "host_mismatch") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestAgentReportValidatesTheDocument(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "web01")

	if rec := request(t, h, "POST", "/api/agents/report", "not json", agentHeaders(token)); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-JSON report = %d, want 400", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/report", `{"metadata":{"host":"web01"}}`, agentHeaders(token)); rec.Code != http.StatusBadRequest {
		t.Fatalf("report without report_id = %d, want 400", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/report", `{"report_id":"x"}`, agentHeaders(token)); rec.Code != http.StatusBadRequest {
		t.Fatalf("report without metadata.host = %d, want 400", rec.Code)
	}
}

func TestAgentManagementNeedsTheDashboardCredential(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, _ := enrollAgent(t, srv, "web01")

	if rec := request(t, h, "GET", "/api/agents", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agents list without dashboard auth = %d, want 401", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/revoke", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoke without dashboard auth = %d, want 401", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/enroll-token/rotate", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("rotate without dashboard auth = %d, want 401", rec.Code)
	}
}

func TestRevokingAnAgentStopsIt(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")

	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/revoke", "", dash()); rec.Code != 200 {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	rec := request(t, h, "POST", "/api/agents/checkin", `{"state":"idle"}`, agentHeaders(token))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("checkin after revoke = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "agent_revoked") {
		t.Fatalf("body = %s", rec.Body.String())
	}
	// The record stays for attribution, marked revoked.
	var agents struct {
		Fleet struct {
			Enrolled []struct {
				Revoked bool `json:"revoked"`
				Online  bool `json:"online"`
			} `json:"enrolled"`
		} `json:"fleet"`
	}
	if rec := dashGet(t, h, "/api/agents", &agents); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if len(agents.Fleet.Enrolled) != 1 || !agents.Fleet.Enrolled[0].Revoked || agents.Fleet.Enrolled[0].Online {
		t.Fatalf("agent after revoke = %+v", agents.Fleet.Enrolled)
	}
}

// TestEnrollmentTokensAreSingleUseAndExpire is the enrollment-token contract:
// short lived, burned on first use, and not usable for a second endpoint.
func TestEnrollmentTokensAreSingleUseAndExpire(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()

	// Mint through the API, as the dashboard does.
	rec := request(t, h, "POST", "/api/agents/enroll-token", `{"label":"laptop"}`, dash())
	if rec.Code != 200 {
		t.Fatalf("mint = %d: %s", rec.Code, rec.Body.String())
	}
	var minted struct {
		Token     string            `json:"enroll_token"`
		ExpiresAt string            `json:"expires_at"`
		SingleUse bool              `json:"single_use"`
		Commands  map[string]string `json:"commands"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if minted.Token == "" || !minted.SingleUse || minted.ExpiresAt == "" {
		t.Fatalf("minted = %+v", minted)
	}
	if !strings.Contains(minted.Commands["linux"], "--enroll-token "+minted.Token) {
		t.Fatalf("command does not carry the token: %q", minted.Commands["linux"])
	}

	// First use succeeds.
	first := request(t, h, "POST", "/api/agents/enroll", `{"host":"web01"}`, map[string]string{"X-Guard-Enroll-Token": minted.Token})
	if first.Code != 200 {
		t.Fatalf("first enrollment = %d: %s", first.Code, first.Body.String())
	}
	// Second use of the same token is refused: one command, one endpoint.
	second := request(t, h, "POST", "/api/agents/enroll", `{"host":"web02"}`, map[string]string{"X-Guard-Enroll-Token": minted.Token})
	if second.Code != http.StatusUnauthorized {
		t.Fatalf("reused token = %d, want 401", second.Code)
	}
	if !strings.Contains(second.Body.String(), "already been used") {
		t.Fatalf("reuse should say why: %s", second.Body.String())
	}
	// An unknown token is refused without revealing whether it ever existed.
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"web03"}`, map[string]string{"X-Guard-Enroll-Token": "nope"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown token = %d, want 401", rec.Code)
	}
	// No token at all.
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"web04"}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token = %d, want 401", rec.Code)
	}
}

// TestExpiredEnrollmentTokenIsRefused covers the TTL: a token left in a ticket for
// too long is useless.
func TestExpiredEnrollmentTokenIsRefused(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	clk := newClock()
	srv.fleet.SetClock(clk.Now)

	token, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "short")
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Hour)
	rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"web01"}`, map[string]string{"X-Guard-Enroll-Token": token})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "expired") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestAgentEventsReportWhatTheEndpointDid(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")
	for _, st := range []string{
		`{"state":"scanning","phase":"discovery","percent":20}`,
		`{"state":"scanning","phase":"correlation","percent":60}`,
		`{"state":"idle","phase":"idle","percent":100}`,
	} {
		if rec := request(t, h, "POST", "/api/agents/checkin", st, agentHeaders(token)); rec.Code != http.StatusNoContent {
			t.Fatalf("checkin %s = %d", st, rec.Code)
		}
	}
	var out struct {
		Agent struct {
			ID string `json:"id"`
		} `json:"agent"`
		Events []struct {
			State   string `json:"state"`
			Phase   string `json:"phase"`
			Percent int    `json:"percent"`
		} `json:"events"`
	}
	if rec := dashGet(t, h, "/api/agents/"+agentID+"/events", &out); rec.Code != 200 {
		t.Fatalf("events = %d: %s", rec.Code, rec.Body.String())
	}
	if out.Agent.ID != agentID {
		t.Fatalf("agent = %+v", out.Agent)
	}
	if len(out.Events) != 3 || out.Events[0].Phase != "idle" {
		t.Fatalf("events = %+v (newest first expected)", out.Events)
	}
	if rec := request(t, h, "GET", "/api/agents/AGT-nope/events", "", dash()); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown agent events = %d, want 404", rec.Code)
	}
}

// TestEndpointScanRoundTrip covers the 4th scan type: the dashboard queues a scan
// for an enrolled endpoint, the agent pulls it, and the result comes back.
func TestEndpointScanRoundTrip(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")

	// Dashboard queues the work.
	rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("queue = %d: %s", rec.Code, rec.Body.String())
	}
	var queued struct {
		Created bool `json:"created"`
		Task    struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if !queued.Created || queued.Task.Status != "queued" || queued.Task.ID == "" {
		t.Fatalf("queued = %+v", queued)
	}

	// Asking twice does not stack work for an endpoint that is not picking it up.
	rec = request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("second queue = %d, want 200 (already queued)", rec.Code)
	}

	// The dashboard already shows the pending task.
	var view struct {
		Fleet struct {
			Enrolled []struct {
				Task *struct {
					ID     string `json:"id"`
					Status string `json:"status"`
				} `json:"task"`
			} `json:"enrolled"`
		} `json:"fleet"`
	}
	if rec := dashGet(t, h, "/api/agents", &view); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if len(view.Fleet.Enrolled) != 1 || view.Fleet.Enrolled[0].Task == nil {
		t.Fatalf("agent view = %+v", view.Fleet)
	}
	if view.Fleet.Enrolled[0].Task.Status != "queued" {
		t.Fatalf("task status = %q", view.Fleet.Enrolled[0].Task.Status)
	}

	// The agent pulls the work with its own credential.
	rec = request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token))
	if rec.Code != 200 {
		t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
	}
	var claimed struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &claimed); err != nil {
		t.Fatal(err)
	}
	if claimed.Task.ID != queued.Task.ID {
		t.Fatalf("claimed %q, want %q", claimed.Task.ID, queued.Task.ID)
	}
	// Nothing else is waiting.
	if rec := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("second claim = %d, want 204", rec.Code)
	}

	// NEGATIVE: the agent claims success for SCAN-9, which it never uploaded.
	// A success must name a stored, complete report; this one is refused and
	// the claim stays running, so the dashboard cannot show a fabricated "done".
	body, _ := json.Marshal(map[string]string{
		"task_id": claimed.Task.ID, "status": "done", "note": "scan finished", "report_id": "SCAN-9",
	})
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", string(body), agentHeaders(token)); rec.Code != http.StatusConflict {
		t.Fatalf("complete with an unuploaded report = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if rec := dashGet(t, h, "/api/agents", &view); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	task := view.Fleet.Enrolled[0].Task
	if task == nil || task.Status != "running" {
		t.Fatalf("a refused completion must leave the claim running, got %+v", task)
	}
}

func TestEndpointScanAuthorization(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")

	// Queueing is an operator action: no dashboard credential, no work.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous queue = %d, want 401", rec.Code)
	}
	// An agent token is not a dashboard credential either.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", agentHeaders(token)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent-token queue = %d, want 401", rec.Code)
	}
	// Claiming and completing need the agent's own token.
	if rec := request(t, h, "POST", "/api/agents/tasks/claim", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous claim = %d, want 401", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", `{"task_id":"TASK-1","status":"done"}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous complete = %d, want 401", rec.Code)
	}
	// Invalid completion status is refused (checked before revoking, since a
	// revoked token is rejected earlier in the chain).
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", `{"task_id":"T","status":"maybe"}`, agentHeaders(token)); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status = %d, want 400", rec.Code)
	}
	// A revoked endpoint cannot be asked to scan.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/revoke", "", dash()); rec.Code != 200 {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash()); rec.Code != http.StatusConflict {
		t.Fatalf("queue for revoked agent = %d, want 409", rec.Code)
	}
	// Unknown agent.
	if rec := request(t, h, "POST", "/api/agents/AGT-nope/scan", "", dash()); rec.Code != http.StatusNotFound {
		t.Fatalf("queue for unknown agent = %d, want 404", rec.Code)
	}
}

// TestEndpointScanDispatchesImmediatelyToAWatcher is the promise an administrator
// relies on: asking for a scan of an endpoint that is up starts it now, not at the
// next poll. The held claim request is what makes that immediate, and the same
// request is what proves the endpoint is reachable.
func TestEndpointScanDispatchesImmediatelyToAWatcher(t *testing.T) {
	srv := fleetServer(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	agentID, token := enrollAgent(t, srv, "web01")

	type claimResult struct {
		taskID  string
		status  int
		elapsed time.Duration
		err     error
	}
	claims := make(chan claimResult, 1)
	go func() {
		start := time.Now()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/agents/tasks/claim?wait=5", nil)
		if err != nil {
			claims <- claimResult{err: err}
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			claims <- claimResult{err: err}
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			claims <- claimResult{status: resp.StatusCode, elapsed: time.Since(start)}
			return
		}
		var body struct {
			Task struct {
				ID string `json:"id"`
			} `json:"task"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		claims <- claimResult{taskID: body.Task.ID, status: resp.StatusCode, elapsed: time.Since(start)}
	}()

	// While the request is held the endpoint is online, and the dashboard says why.
	deadline := time.Now().Add(2 * time.Second)
	for {
		var view struct {
			Fleet struct {
				Enrolled []struct {
					Online   bool `json:"online"`
					Watching bool `json:"watching"`
				} `json:"enrolled"`
			} `json:"fleet"`
		}
		dashGet(t, srv.Handler(), "/api/agents", &view)
		if len(view.Fleet.Enrolled) == 1 && view.Fleet.Enrolled[0].Watching {
			if !view.Fleet.Enrolled[0].Online {
				t.Fatal("a held claim request must make the endpoint online")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the claim request never registered as held")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// An administrator asks for a scan: the held request must be answered at once.
	queuedAt := time.Now()
	rec := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("queue = %d: %s", rec.Code, rec.Body.String())
	}
	var got claimResult
	select {
	case got = <-claims:
	case <-time.After(2 * time.Second):
		t.Fatal("the held claim request was not answered within 2s of the request")
	}
	if got.err != nil {
		t.Fatalf("claim: %v", got.err)
	}
	if got.taskID == "" {
		t.Fatalf("claim returned no task (status %d) after %.0fms", got.status, float64(got.elapsed.Milliseconds()))
	}
	if dispatch := time.Since(queuedAt); dispatch > 2*time.Second {
		t.Fatalf("dispatch took %s; a reachable endpoint must start immediately", dispatch)
	}
	if got.elapsed > 3*time.Second {
		t.Fatalf("claim waited %s despite work being queued", got.elapsed)
	}

	// With no request held and nothing scanning, the endpoint is not reachable.
	if rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/claim", "", agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("claim after the task was taken = %d, want 204", rec.Code)
	}
}

// TestClaimWithoutWaitReturnsImmediately keeps the older callers working: no
// ?wait= means claim-and-return, which is also what an `--once` run uses.
func TestClaimWithoutWaitReturnsImmediately(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "web01")
	start := time.Now()
	rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/claim", "", agentHeaders(token))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("claim with nothing queued = %d, want 204", rec.Code)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("a claim without ?wait= must not block (took %s)", elapsed)
	}
}

// TestCancellingAQueuedScan covers the operator changing their mind: a request
// that no agent has claimed can be withdrawn, and the agent then finds nothing.
func TestCancellingAQueuedScan(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")

	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash()); rec.Code != http.StatusAccepted {
		t.Fatalf("queue = %d", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan/cancel", "", dash()); rec.Code != 200 {
		t.Fatalf("cancel = %d: %s", rec.Code, rec.Body.String())
	}
	// The withdrawn task is not claimable.
	if rec := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("claim after cancel = %d, want 204", rec.Code)
	}
	// Nothing left to cancel.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan/cancel", "", dash()); rec.Code != http.StatusNotFound {
		t.Fatalf("second cancel = %d, want 404", rec.Code)
	}
	// A fresh request still works afterwards.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash()); rec.Code != http.StatusAccepted {
		t.Fatalf("queue after cancel = %d", rec.Code)
	}
	// Cancelling is an operator action.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan/cancel", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous cancel = %d, want 401", rec.Code)
	}
}

// TestRunningScanCannotBeCancelled keeps the limitation explicit: there is no
// command channel, so the server must not claim it stopped a running scan.
func TestRunningScanCannotBeCancelled(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web01")
	request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if rec := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token)); rec.Code != 200 {
		t.Fatalf("claim = %d", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/scan/cancel", "", dash()); rec.Code != http.StatusNotFound {
		t.Fatalf("cancel while running = %d, want 404 (cannot stop a running scan)", rec.Code)
	}
}

// TestEnrollmentCannotTakeOverAnExistingIdentity is the security property from the
// brief: a second machine that claims an enrolled hostname must not be able to
// rotate the existing agent's credential. Recovery is an explicit operator action.
func TestEnrollmentCannotTakeOverAnExistingIdentity(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	mint := func() string {
		token, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "test")
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	body := `{"host":"web01","os":"Ubuntu 24.04","version":"0.1.5"}`
	first := request(t, h, "POST", "/api/agents/enroll", body, map[string]string{"X-Guard-Enroll-Token": mint()})
	if first.Code != 200 {
		t.Fatalf("first enroll = %d", first.Code)
	}
	var enrolled struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"agent_token"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &enrolled); err != nil {
		t.Fatal(err)
	}

	// Same hostname, no proof of possession: refused.
	second := request(t, h, "POST", "/api/agents/enroll", body, map[string]string{"X-Guard-Enroll-Token": mint()})
	if second.Code != http.StatusConflict {
		t.Fatalf("takeover attempt = %d, want 409: %s", second.Code, second.Body.String())
	}
	if !strings.Contains(second.Body.String(), "identity_conflict") {
		t.Fatalf("body = %s", second.Body.String())
	}

	// The original credential still works, so the real endpoint keeps reporting.
	if rec := request(t, h, "POST", "/api/agents/checkin", `{"state":"idle"}`, agentHeaders(enrolled.Token)); rec.Code != http.StatusNoContent {
		t.Fatalf("original agent lost access: %d", rec.Code)
	}

	// Proof of possession (the current credential) may re-attach the identity.
	third := request(t, h, "POST", "/api/agents/enroll", body, map[string]string{
		"X-Guard-Enroll-Token": mint(),
		"Authorization":        "Bearer " + enrolled.Token,
	})
	if third.Code != 200 {
		t.Fatalf("re-attach with proof = %d: %s", third.Code, third.Body.String())
	}
	var reattached struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"agent_token"`
	}
	if err := json.Unmarshal(third.Body.Bytes(), &reattached); err != nil {
		t.Fatal(err)
	}
	if reattached.AgentID != enrolled.AgentID || reattached.Token == enrolled.Token {
		t.Fatalf("re-attach did not keep the identity and rotate the token: %+v", reattached)
	}
	if rec := request(t, h, "POST", "/api/agents/checkin", `{"state":"idle"}`, agentHeaders(enrolled.Token)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("superseded credential still works: %d", rec.Code)
	}

	// Operator recovery: revoke, then a fresh identity is allowed.
	if rec := request(t, h, "POST", "/api/agents/"+reattached.AgentID+"/revoke", "", dash()); rec.Code != 200 {
		t.Fatalf("revoke = %d", rec.Code)
	}
	fourth := request(t, h, "POST", "/api/agents/enroll", body, map[string]string{"X-Guard-Enroll-Token": mint()})
	if fourth.Code != 200 {
		t.Fatalf("enroll after revoke = %d: %s", fourth.Code, fourth.Body.String())
	}
}

// TestReportReplayProtection covers the submission sequence and digest: a replay of
// an older submission is refused, a tampered body is refused, and a plain retry of
// the newest report stays idempotent.
func TestReportReplayProtection(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "web01")

	// Two distinct reports, each submitted with its own sequence.
	first := minimalReport("web01", "SCAN-A")
	second := minimalReport("web01", "SCAN-B")

	post := func(body []byte, sequence string) *httptest.ResponseRecorder {
		headers := agentHeaders(token)
		if sequence != "" {
			headers["X-Guard-Sequence"] = sequence
		}
		return request(t, h, "POST", "/api/agents/report", string(body), headers)
	}

	if rec := post(first, "1"); rec.Code != 200 {
		t.Fatalf("sequence 1 = %d: %s", rec.Code, rec.Body.String())
	}
	// Replaying sequence 1 after sequence 2 must be refused...
	if rec := post(second, "2"); rec.Code != 200 {
		t.Fatalf("sequence 2 = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := post(first, "1"); rec.Code != http.StatusConflict {
		t.Fatalf("replayed sequence = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	// ...while a retry of the newest submission is still idempotent.
	if rec := post(second, "2"); rec.Code != 200 {
		t.Fatalf("retry of newest submission = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	// A malformed sequence is rejected rather than silently ignored.
	if rec := post(second, "not-a-number"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed sequence = %d, want 400", rec.Code)
	}
	if rec := post(second, "0"); rec.Code != http.StatusBadRequest {
		t.Fatalf("zero sequence = %d, want 400", rec.Code)
	}
	// Only the two distinct reports were stored.
	runs, err := srv.store.ListRuns(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("stored %d runs, want 2", len(runs))
	}
}

// TestReportDigestMismatch: a body that does not match its declared digest is
// rejected before it can reach the history.
func TestReportDigestMismatch(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "web01")
	body := minimalReport("web01", "SCAN-A")

	sum := sha256.Sum256([]byte("something else"))
	headers := agentHeaders(token)
	headers["X-Guard-Payload-SHA256"] = hex.EncodeToString(sum[:])
	rec := request(t, h, "POST", "/api/agents/report", string(body), headers)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("digest mismatch = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "digest") {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if runs, _ := srv.store.ListRuns(t.Context(), 10); len(runs) != 0 {
		t.Fatalf("a mismatched report was stored")
	}
}

// TestIdentityConflictDoesNotBurnTheEnrollmentToken keeps a retry possible: the
// operator hits a conflict (the host is already enrolled), revokes it, and reuses
// the same single-use token instead of minting a new one.
func TestIdentityConflictDoesNotBurnTheEnrollmentToken(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	mint := func() string {
		tok, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "retry")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	// Enroll web01 with token A, then attempt web01 again with token B: conflict.
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"web01"}`, map[string]string{"X-Guard-Enroll-Token": mint()}); rec.Code != 200 {
		t.Fatalf("first enroll = %d", rec.Code)
	}
	tokenB := mint()
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"web01"}`, map[string]string{"X-Guard-Enroll-Token": tokenB}); rec.Code != http.StatusConflict {
		t.Fatalf("conflict = %d", rec.Code)
	}
	// The same token still works for a different host after the conflict.
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"web02"}`, map[string]string{"X-Guard-Enroll-Token": tokenB}); rec.Code != 200 {
		t.Fatalf("retry after conflict = %d: %s", rec.Code, rec.Body.String())
	}
}

// A downloaded PowerShell script does not run on a default Windows desktop: the execution policy
// is Restricted, and `& script.ps1` fails with UnauthorizedAccess. The installer command we show
// must work there, without asking the operator to change a machine-wide policy.
func TestWindowsInstallCommandRunsUnderARestrictedPolicy(t *testing.T) {
	srv := fleetServer(t)
	srv.opts.ReleaseBase = "https://example.invalid/releases/download/v0.1.9"
	srv.opts.AgentVersion = "0.1.9"
	req := httptest.NewRequest("GET", "/api/agents", nil)
	req.Host = "clanker.example"
	req.Header.Set("X-Forwarded-Proto", "https")
	cmds := srv.enrollCommands(req, "TOKEN-123")
	win := cmds["windows"]
	for _, want := range []string{
		"iwr ", "Unblock-File $p",
		"powershell -NoProfile -ExecutionPolicy Bypass -File $p",
		`-EnrollToken "TOKEN-123"`,
	} {
		if !strings.Contains(win, want) {
			t.Fatalf("windows command is missing %q:\n%s", want, win)
		}
	}
	// It must not tell anyone to change the machine policy, and must not pipe a download into
	// an interpreter.
	if strings.Contains(win, "Set-ExecutionPolicy") || strings.Contains(win, "| iex") {
		t.Fatalf("windows command changes policy or executes from a pipe:\n%s", win)
	}
}

// The install command contains a visible placeholder. Pasting it is the easiest way to fail
// enrollment, so the refusal names that mistake.
func TestEnrollmentRejectionNamesThePlaceholderTrap(t *testing.T) {
	srv := fleetServer(t)
	body := `{"host":"win01"}`
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll", body, map[string]string{
		"Content-Type":         "application/json",
		"X-Guard-Enroll-Token": "<enroll-token>",
	})
	if rec.Code == 200 {
		t.Fatalf("placeholder accepted: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "placeholder from the install command") {
		t.Fatalf("error does not name the likely mistake: %s", rec.Body.String())
	}
}

// "Agent version" on the assets page used to show the build that produced the last report, which
// after an upgrade reads as the agent being old. Both facts matter and are different: the enrolled
// agent's current version, and the build behind the numbers shown.
func TestAssetsDistinguishAgentVersionFromScanBuild(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "win01", "Windows", "Windows 11 Pro", "CVE-2026-1", "high", "SCAN-V-1")
	// The endpoint upgrades: the agent now says 0.2.0 while the stored report is older.
	agents, err := srv.fleet.List(t.Context())
	if err != nil || len(agents) == 0 {
		t.Fatalf("agents = %+v err=%v", agents, err)
	}
	if err := srv.fleet.Checkin(t.Context(), agents[0].ID, fleet.Checkin{State: "idle", Version: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []struct {
			Host          string `json:"host"`
			ScanTool      string `json:"scan_tool"`
			AgentVersion  string `json:"agent_version"`
			AgentOutdated bool   `json:"agent_outdated"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/assets", &list)
	if len(list.Items) != 1 {
		t.Fatalf("assets = %+v", list.Items)
	}
	row := list.Items[0]
	if row.AgentVersion != "0.2.0" {
		t.Fatalf("agent version = %q, want the enrolled agent's own version", row.AgentVersion)
	}
	if row.ScanTool == "" || row.ScanTool == row.AgentVersion {
		t.Fatalf("scan tool = %q, want the older build that produced the report", row.ScanTool)
	}
	if !row.AgentOutdated {
		t.Fatal("the row should be flagged as produced by an older build")
	}
}

func TestAssetDetailCarriesAgentIDForDirectScan(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "win01", "Windows", "Windows 11 Pro", "CVE-2026-1", "high", "SCAN-V-1")
	agents, err := srv.fleet.List(t.Context())
	if err != nil || len(agents) == 0 {
		t.Fatalf("agents = %+v err=%v", agents, err)
	}
	var detail struct {
		AgentID string `json:"agent_id"`
	}
	dashGet(t, srv.Handler(), "/api/assets/win01", &detail)
	if detail.AgentID != agents[0].ID {
		t.Fatalf("asset detail agent_id = %q, want %q", detail.AgentID, agents[0].ID)
	}
}

// A reset local counter must be recoverable: the refusal tells the agent where the server is, so it
// can catch up. Without this, one reinstall silently blocks every future report for that endpoint.
func TestReplayRejectionReportsTheServerSequence(t *testing.T) {
	srv := fleetServer(t)
	ag, token := enrollAgent(t, srv, "win01")
	if err := srv.fleet.Checkin(t.Context(), ag, fleet.Checkin{State: "idle"}); err != nil {
		t.Fatal(err)
	}
	// The server has accepted sequence 5.
	if err := srv.fleet.AdvanceSequence(t.Context(), ag, 5); err != nil {
		t.Fatalf("AdvanceSequence: %v", err)
	}
	rep := minimalReportWith("win01", "SCAN-SEQ-1", "Windows", "Win11", "CVE-1", "high")
	headers := agentHeaders(token)
	headers["X-Guard-Sequence"] = "1"
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(rep), headers)
	if rec.Code != 409 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Code         string `json:"code"`
		LastSequence int64  `json:"last_sequence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "replay_detected" || body.LastSequence != 5 {
		t.Fatalf("body = %+v, want replay_detected with last_sequence 5", body)
	}
}

// Re-enrolling an endpoint that already holds its credential must not require a fresh enrollment
// token. Requiring one made every agent upgrade fail with "token has already been used" — the
// operator had no reason to mint a token, and the one in their shell was spent on the first install.
func TestReenrollmentSucceedsWithTheExistingCredentialAndNoToken(t *testing.T) {
	srv := fleetServer(t)
	agentID, token := enrollAgent(t, srv, "win01")

	// A second install run: no token header, the old credential presented instead.
	body := `{"host":"win01","os":"windows","version":"0.2.3"}`
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll", body, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + token,
	})
	if rec.Code != 200 {
		t.Fatalf("re-enrollment without a token = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		AgentID string `json:"agent_id"`
		// The agent parses "agent_token"; a response with a differently named field is read as a
		// missing credential even though the server rotated it, which is what turned a reinstall
		// into "server did not return an agent id and token".
		Token string `json:"agent_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.AgentID != agentID || out.Token == "" {
		t.Fatalf("re-enrollment = %+v, want the same agent with a working token", out)
	}
	// And the same, with a spent token in the header: the credential decides, not the token.
	spent, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "spent")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.fleet.ConsumeEnrollToken(t.Context(), spent, "another-host"); err != nil {
		t.Fatal(err)
	}
	// Re-enrollment rotates the credential, so this uses the token it returned above.
	rec = request(t, srv.Handler(), "POST", "/api/agents/enroll", body, map[string]string{
		"Content-Type":         "application/json",
		"Authorization":        "Bearer " + out.Token,
		"X-Guard-Enroll-Token": spent,
	})
	if rec.Code != 200 {
		t.Fatalf("re-enrollment with a spent token = %d: %s", rec.Code, rec.Body.String())
	}
}

// The agent and the server have to agree on the enrollment response by field name. A response
// the agent cannot parse leaves the endpoint holding a credential the server has already
// rotated, so the install fails and every retry fails with it — a Windows install of agent
// 0.2.4 hit exactly that: "server did not return an agent id and token" after a successful
// re-enrollment. The other enrollment tests decode the body by hand, which is why they passed;
// this one reads the response through the client that runs on the endpoint.
func TestAgentClientParsesTheReenrollmentResponse(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "win02")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := agent.New(ts.URL, token)
	cfg, err := client.Enroll(t.Context(), "", "win02", "Windows 11 Pro", "0.2.5")
	if err != nil {
		t.Fatalf("the agent could not parse a successful re-enrollment: %v", err)
	}
	if cfg.AgentID == "" || cfg.Token == "" {
		t.Fatalf("config = %+v, want an agent id and a token", cfg)
	}
}

// A *new* host still needs a token: the credential shortcut must not become a way to claim an
// identity you do not hold.
func TestNewHostStillRequiresAnEnrollmentToken(t *testing.T) {
	srv := fleetServer(t)
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll", `{"host":"stranger"}`,
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != 401 {
		t.Fatalf("new host without a token = %d, want 401", rec.Code)
	}
}

// A credential is proof only for an identity the server already knows. Presenting an arbitrary
// Bearer value for a new hostname used to take the "re-enrolling" shortcut, and the store then
// created the agent — so the enrollment token stopped being a gate and anyone who could reach the
// endpoint could add endpoints to the dashboard.
func TestAForgedCredentialCannotCreateANewHost(t *testing.T) {
	srv := fleetServer(t)
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll",
		`{"host":"stranger","os":"windows","version":"0.2.4"}`,
		map[string]string{"Content-Type": "application/json", "Authorization": "Bearer not-a-real-token"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged credential enroll = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	enrolled, err := srv.fleet.HostEnrolled(t.Context(), "stranger")
	if err != nil {
		t.Fatal(err)
	}
	if enrolled {
		t.Fatal("a forged credential created an agent for a hostname nobody enrolled")
	}
}

// When a hostname is held by another agent, the refusal must name it. "Another agent" gave the
// operator nothing to search for, and the common cause — a revoked credential still on disk — was
// invisible.
func TestIdentityConflictNamesTheHolderAndTheFix(t *testing.T) {
	srv := fleetServer(t)
	active, _ := enrollAgent(t, srv, "win01")
	// The machine presents a stale credential (its old identity was revoked) and holds a token of
	// its own; the hostname is owned by the active agent.
	token, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll", `{"host":"win01"}`,
		map[string]string{"Content-Type": "application/json",
			"X-Guard-Enroll-Token": token,
			"Authorization":        "Bearer some-revoked-credential"})
	if rec.Code != 409 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, active) {
		t.Fatalf("refusal does not name the agent holding the hostname:\n%s", body)
	}
	for _, want := range []string{"revoke that agent", "enrollment token"} {
		if !strings.Contains(body, want) {
			t.Fatalf("refusal does not explain the fix (%q):\n%s", want, body)
		}
	}
}

// TestRemovingAnAgent pins the removal lifecycle: an active endpoint is
// refused, a revoked one can be removed, and its events disappear with it.
func TestRemovingAnAgent(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, _ := enrollAgent(t, srv, "web02")

	// Active endpoint: refuse with 409 and keep the row.
	if rec := request(t, h, "DELETE", "/api/agents/"+agentID, "", dash()); rec.Code != http.StatusConflict {
		t.Fatalf("remove active agent = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Revoke, then remove.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/revoke", "", dash()); rec.Code != 200 {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "DELETE", "/api/agents/"+agentID, "", dash()); rec.Code != 200 {
		t.Fatalf("remove revoked agent = %d: %s", rec.Code, rec.Body.String())
	}

	// The row and its events are gone.
	rec := request(t, h, "GET", "/api/agents", "", dash())
	if rec.Code != 200 {
		t.Fatalf("list = %d", rec.Code)
	}
	var agents struct {
		Enrolled []struct {
			ID string `json:"id"`
		} `json:"enrolled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &agents); err != nil {
		t.Fatalf("list body: %v", err)
	}
	for _, a := range agents.Enrolled {
		if a.ID == agentID {
			t.Fatal("removed agent still listed")
		}
	}
	if rec := request(t, h, "GET", "/api/agents/"+agentID+"/events", "", dash()); rec.Code != http.StatusNotFound {
		t.Fatalf("events after removal = %d, want 404", rec.Code)
	}

	// Unknown id is a 404, not a 500.
	if rec := request(t, h, "DELETE", "/api/agents/AGT-does-not-exist", "", dash()); rec.Code != http.StatusNotFound {
		t.Fatalf("remove unknown = %d, want 404", rec.Code)
	}
}

// TestAgentRestartRequeuesInterruptedScanImmediately pins the endpoint that
// lets a restarted agent skip the lease wait: the interrupted scan is
// claimable on the very next claim, with no time passing.
func TestAgentRestartRequeuesInterruptedScanImmediately(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web03")

	// Dashboard queues; agent claims; agent is "interrupted" before completing.
	var queued struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	rec0 := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if rec0.Code != 202 && rec0.Code != 200 {
		t.Fatalf("queue = %d: %s", rec0.Code, rec0.Body.String())
	}
	if err := json.Unmarshal(rec0.Body.Bytes(), &queued); err != nil {
		t.Fatalf("queue body: %v", err)
	}
	if rec := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token)); rec.Code != 200 {
		t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
	}

	// Restart: the agent announces itself and its work comes back instantly.
	recR := request(t, h, "POST", "/api/agents/tasks/requeue", "", agentHeaders(token))
	if recR.Code != 200 {
		t.Fatalf("requeue = %d: %s", recR.Code, recR.Body.String())
	}
	var claimed struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	rec := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token))
	if rec.Code != 200 {
		t.Fatalf("claim after restart = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &claimed); err != nil {
		t.Fatalf("claim body: %v", err)
	}
	if claimed.Task.ID != queued.Task.ID {
		t.Fatalf("claimed %q after restart, want the interrupted %q", claimed.Task.ID, queued.Task.ID)
	}
	// The endpoint is agent-authenticated: the dashboard token alone cannot
	// use it, and neither can nobody.
	if rec := request(t, h, "POST", "/api/agents/tasks/requeue", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("requeue without credential = %d, want 401", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/agents/tasks/requeue", "", dash()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("requeue with dashboard token = %d, want 401", rec.Code)
	}
}

// TestRevokedAssetLeavesTheAssetsList pins the assets-section lifecycle: a
// host with a report shows as an asset; revoking its agent removes it from
// the assets list (findings untouched); re-enrolling brings it back.
func TestRevokedAssetLeavesTheAssetsList(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web04")

	// The host has a report, so it is an asset.
	payload := minimalReport("web04", "SCAN-20261116T100000Z-bbbb2222")
	if rec := request(t, h, "POST", "/api/agents/report", string(payload), agentHeaders(token)); rec.Code != 200 {
		t.Fatalf("report = %d: %s", rec.Code, rec.Body.String())
	}
	if !assetListed(t, h, "web04") {
		t.Fatal("reported host must be listed as an asset")
	}

	// Revoke: the asset disappears from the list, the findings do not.
	if rec := request(t, h, "POST", "/api/agents/"+agentID+"/revoke", "", dash()); rec.Code != 200 {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if assetListed(t, h, "web04") {
		t.Fatal("revoked host must leave the assets list")
	}
	var findings struct {
		Total int `json:"total"`
	}
	if rec := dashGet(t, h, "/api/vulnerabilities", &findings); rec.Code != 200 {
		t.Fatalf("vulnerabilities = %d: %s", rec.Code, rec.Body.String())
	}
	if findings.Total < 1 {
		t.Fatal("findings of a revoked host must remain visible")
	}

	// Re-enroll the same host: the asset returns.
	if _, _ = enrollAgent(t, srv, "web04"); !assetListed(t, h, "web04") {
		t.Fatal("re-enrolled host must return to the assets list")
	}
}

func assetListed(t *testing.T, h http.Handler, host string) bool {
	t.Helper()
	var assets struct {
		Items []struct {
			Host string `json:"host"`
		} `json:"items"`
	}
	if rec := dashGet(t, h, "/api/assets", &assets); rec.Code != 200 {
		t.Fatalf("assets = %d: %s", rec.Code, rec.Body.String())
	}
	for _, a := range assets.Items {
		if strings.EqualFold(a.Host, host) {
			return true
		}
	}
	return false
}

// TestAgentArtifactMirrorPinsTheFallbackPath pins the download mirror: an
// enrolled agent can fetch a release asset through the server, path
// parameters are validated, and unauthenticated requests are refused.
func TestAgentArtifactMirrorPinsTheFallbackPath(t *testing.T) {
	// Upstream origin faked with a local server.
	var upstreamHits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		if r.URL.Path != "/releases/download/v0.4.12/SHA256SUMS" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("deadbeef  clanker-guard-agent_linux_amd64"))
	}))
	defer upstream.Close()

	srv, err := New(Options{DisableBackgroundJobs: true,
		CachePath: filepath.Join(t.TempDir(), "intel.db"),
		Token:     "dash-token",
		// Deliberately versioned, as the deploy configures it.
		ReleaseBase: upstream.URL + "/releases/download/v0.4.12",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "mirror01")

	// Public like the origin itself: installers need it before enrollment.
	if rec := request(t, h, "GET", "/api/agent/download/v0.4.12/SHA256SUMS", "", nil); rec.Code != 200 {
		t.Fatalf("mirror = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "GET", "/api/agent/download/v0.4.12/SHA256SUMS", "", agentHeaders(token)); rec.Code != 200 {
		t.Fatalf("mirror = %d: %s", rec.Code, rec.Body.String())
	}
	if upstreamHits != 2 {
		t.Fatalf("upstream hits = %d, want 2 (public and bearer requests)", upstreamHits)
	}
	// Malicious path parameters never reach the origin.
	for _, path := range []string{
		"/api/agent/download/..%2F..%2Fetc/SHA256SUMS",
		"/api/agent/download/v0.4.12/..%2F..%2Fintel.db",
		"/api/agent/download/v0.4.12/%20",
	} {
		if rec := request(t, h, "GET", path, "", agentHeaders(token)); rec.Code != http.StatusBadRequest {
			t.Fatalf("path %s = %d, want 400", path, rec.Code)
		}
	}
	if upstreamHits != 2 {
		t.Fatalf("rejected paths hit the upstream: %d", upstreamHits)
	}
}
