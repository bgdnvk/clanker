package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAgentProtocolCompatibilityAndLegacyAcceptance(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()

	// An incompatible enrollment request is refused before the token is spent.
	enrollTok, _, err := srv.fleet.MintEnrollToken(t.Context(), time.Hour, "proto")
	if err != nil {
		t.Fatal(err)
	}
	enrollHeaders := map[string]string{
		"X-Guard-Enroll-Token":       enrollTok,
		"X-Guard-Agent-Protocol":     "99",
		"X-Guard-Agent-Version":      "9.9.9",
		"X-Guard-Agent-Capabilities": "durable-queue",
	}
	rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"proto-host","os":"Linux","version":"9.9.9"}`, enrollHeaders)
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("unsupported protocol enrollment = %d: %s", rec.Code, rec.Body.String())
	}
	var unsupported struct {
		Code        string `json:"code"`
		Error       string `json:"error"`
		MinProtocol int    `json:"min_protocol"`
		MaxProtocol int    `json:"max_protocol"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &unsupported); err != nil {
		t.Fatal(err)
	}
	if unsupported.Code != "agent_protocol_unsupported" || unsupported.MinProtocol != 1 ||
		unsupported.MaxProtocol != 1 || !strings.Contains(unsupported.Error, "upgrade") {
		t.Fatalf("unsupported response = %+v", unsupported)
	}
	if rec.Header().Get("X-Guard-Agent-Protocol-Min") != "1" || rec.Header().Get("X-Guard-Agent-Protocol-Max") != "1" {
		t.Fatalf("protocol headers missing: %v", rec.Header())
	}

	// The same token still works for a legacy agent (no protocol header), and
	// for a supported protocol header.
	legacy := request(t, h, "POST", "/api/agents/enroll", `{"host":"proto-legacy","os":"Linux","version":"0.4.28"}`,
		map[string]string{"X-Guard-Enroll-Token": enrollTok})
	if legacy.Code != http.StatusOK {
		t.Fatalf("legacy enrollment after refused request = %d: %s", legacy.Code, legacy.Body.String())
	}
	var enrolled struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"agent_token"`
	}
	_ = json.Unmarshal(legacy.Body.Bytes(), &enrolled)
	if enrolled.Token == "" {
		t.Fatal("legacy enrollment returned no token")
	}
	// Legacy check-in (no protocol header) is accepted.
	if rec := request(t, h, "POST", "/api/agents/checkin", `{"state":"idle","phase":"idle","percent":100}`, agentHeaders(enrolled.Token)); rec.Code != http.StatusNoContent {
		t.Fatalf("legacy checkin = %d: %s", rec.Code, rec.Body.String())
	}
	// Supported protocol request is accepted and carries the range headers.
	okHeaders := agentHeaders(enrolled.Token)
	okHeaders["X-Guard-Agent-Protocol"] = "1"
	okHeaders["X-Guard-Agent-Capabilities"] = "durable-queue,task-attempts"
	rec = request(t, h, "POST", "/api/agents/checkin", `{"state":"idle","phase":"idle","percent":100}`, okHeaders)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("supported protocol checkin = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Guard-Agent-Protocol-Max") != "1" {
		t.Fatalf("supported response missing protocol headers: %v", rec.Header())
	}
	// Explicitly unsupported authenticated request is rejected with guidance.
	badHeaders := agentHeaders(enrolled.Token)
	badHeaders["X-Guard-Agent-Protocol"] = "2"
	rec = request(t, h, "POST", "/api/agents/checkin", `{"state":"idle","phase":"idle","percent":100}`, badHeaders)
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("unsupported protocol checkin = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "agent_protocol_unsupported") {
		t.Fatalf("unsupported checkin body = %s", rec.Body.String())
	}
	// No report was accepted from the rejected protocol request.
	if rows, err := srv.store.ListRuns(t.Context(), 10); err != nil || len(rows) != 0 {
		t.Fatalf("rejected protocol created runs: %v %v", rows, err)
	}
}
