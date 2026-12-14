package api

import (
	"net/http"
	"testing"
)

func TestClaimReceiptIsAtomicAndImmutable(t *testing.T) {
	srv := fleetServer(t)
	id, token := enrollAgent(t, srv, "host")
	task := queueClaimedScan(t, srv, id, token)
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = task
	headers["X-Guard-Attempt"] = "2"
	headers["X-Guard-Sequence"] = "1"
	body := string(reportWithCompleteness(t, "host", "SCAN-TX", true))
	post := func(body string, want int) {
		t.Helper()
		rec := request(t, srv.Handler(), "POST", "/api/agents/report", body, headers)
		if rec.Code != want {
			t.Fatalf("status %d, want %d: %s", rec.Code, want, rec.Body.String())
		}
	}
	post(body, http.StatusConflict)
	headers["X-Guard-Attempt"] = "1"
	db := srv.store.DB()
	if _, err := db.Exec("CREATE TRIGGER fail_agent_update BEFORE UPDATE ON agents BEGIN SELECT RAISE(ABORT, 'test'); END"); err != nil {
		t.Fatal(err)
	}
	post(body, http.StatusInternalServerError)
	if _, err := db.Exec("DROP TRIGGER fail_agent_update"); err != nil {
		t.Fatal(err)
	}
	rows, err := srv.store.ListRuns(t.Context(), 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("failed transaction left %d runs: %v", len(rows), err)
	}
	pending, err := srv.fleet.LatestTask(t.Context(), id)
	if err != nil || pending == nil || pending.Status != "running" {
		t.Fatalf("lost claim %+v %v", pending, err)
	}
	post(body, http.StatusOK)
	post(body, http.StatusOK)
	post(string(reportWithCompleteness(t, "host", "SCAN-TX", false)), http.StatusConflict)
	var events int
	if err := db.QueryRow("SELECT count(*) FROM agent_events WHERE agent_id=? AND phase='report'", id).Scan(&events); err != nil || events != 1 {
		t.Fatalf("expected a single committed receipt event, got %d %v", events, err)
	}
	next := queueClaimedScan(t, srv, id, token)
	rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/complete", completeBody(next, "done", "SCAN-TX"), agentHeaders(token))
	if rec.Code != 409 {
		t.Fatal("previous report accepted for new task")
	}
}
