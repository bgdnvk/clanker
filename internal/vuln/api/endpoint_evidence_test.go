package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

// reportWithCompleteness is a synthetic endpoint report for host, with the
// completeness flag set the way a current agent would send it.
func reportWithCompleteness(t *testing.T, host, reportID string, complete bool) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(minimalReport(host, reportID), &doc); err != nil {
		t.Fatal(err)
	}
	meta, _ := doc["metadata"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
		doc["metadata"] = meta
	}
	meta["complete"] = complete
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// queueClaimedScan queues a scan for the agent, claims it as the agent and
// returns the task ID.
func queueClaimedScan(t *testing.T, srv *Server, agentID, token string) string {
	t.Helper()
	h := srv.Handler()
	q := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if q.Code != http.StatusAccepted && q.Code != http.StatusOK {
		t.Fatalf("queue = %d: %s", q.Code, q.Body.String())
	}
	c := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token))
	if c.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", c.Code, c.Body.String())
	}
	var claimed struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	if err := json.Unmarshal(c.Body.Bytes(), &claimed); err != nil || claimed.Task.ID == "" {
		t.Fatalf("claim body: %v %s", err, c.Body.String())
	}
	return claimed.Task.ID
}

func completeBody(taskID, status, reportID string) string {
	b, _ := json.Marshal(map[string]any{"task_id": taskID, "attempt": 1, "status": status, "note": "test", "report_id": reportID})
	return string(b)
}

// TestCompleteDoneRequiresAStoredCompleteReport is the negative proof for the
// release rule: a task may only succeed with a durable, readable, COMPLETE
// report from the same enrolled agent. Each refusal below was accepted by the
// unfixed server (HTTP 204) before this change.
func TestCompleteDoneRequiresAStoredCompleteReport(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web20")

	// (a) A report ID that was never uploaded.
	taskA := queueClaimedScan(t, srv, agentID, token)
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", completeBody(taskA, "done", "SCAN-FAKE-9"), agentHeaders(token)); rec.Code != http.StatusConflict {
		t.Fatalf("done with an unknown report = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	// The refused claim is still running. Close it honestly as failed before
	// the next case, which is the only outcome the endpoint may report for it.
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", completeBody(taskA, "failed", ""), agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("failed outcome for the refused claim = %d: %s", rec.Code, rec.Body.String())
	}

	// (b) A stored report that declares itself INCOMPLETE.
	taskB := queueClaimedScan(t, srv, agentID, token)
	if rec := request(t, h, "POST", "/api/agents/report", string(reportWithCompleteness(t, "web20", "SCAN-PARTIAL-1", false)), agentHeaders(token)); rec.Code != http.StatusOK {
		t.Fatalf("partial upload = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", completeBody(taskB, "done", "SCAN-PARTIAL-1"), agentHeaders(token)); rec.Code != http.StatusConflict {
		t.Fatalf("done with an incomplete report = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// (c) A stored COMPLETE report from the same agent is the one success path.
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = taskB
	headers["X-Guard-Attempt"] = "1"
	if rec := request(t, h, "POST", "/api/agents/report", string(reportWithCompleteness(t, "web20", "SCAN-COMPLETE-1", true)), headers); rec.Code != http.StatusOK {
		t.Fatalf("complete upload = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", completeBody(taskB, "done", "SCAN-COMPLETE-1"), agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("done with a complete stored report = %d, want 204: %s", rec.Code, rec.Body.String())
	}
}

// TestCompleteRejectsTasksThatWereNeverClaimed: a queued task has not been
// handed to an agent, so the agent cannot report it finished.
func TestCompleteRejectsTasksThatWereNeverClaimed(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "web21")
	q := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	var queued struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	if err := json.Unmarshal(q.Body.Bytes(), &queued); err != nil || queued.Task.ID == "" {
		t.Fatalf("queue body: %v %s", err, q.Body.String())
	}
	if rec := request(t, h, "POST", "/api/agents/tasks/complete", completeBody(queued.Task.ID, "failed", ""), agentHeaders(token)); rec.Code != http.StatusConflict {
		t.Fatalf("completing an unclaimed task = %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

// TestSnapshotSupportsLaterWrites: an agent-side snapshot must accept the
// writes the agent itself performs later (sync state, advisories).
func TestSnapshotSupportsLaterWrites(t *testing.T) {
	srv, _ := newTestServer(t)
	path, _, err := srv.intelSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st, err := intel.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.RecordSync(context.Background(), "KEV", 1, "snapshot write probe"); err != nil {
		t.Fatalf("write to a snapshot after reopening: %v", err)
	}
}
