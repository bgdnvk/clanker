package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

func TestAgentStoreFailureIsRetryable(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "availability")
	if err := srv.store.DB().Close(); err != nil {
		t.Fatal(err)
	}
	rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/claim", "", agentHeaders(token))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("store failure should not revoke an agent: %d %s", rec.Code, rec.Body.String())
	}
}

func TestExpiringAcceptanceReleasesFleetConnection(t *testing.T) {
	srv := fleetServer(t)
	id, _ := enrollAgent(t, srv, "test-host")
	postReport(t, srv, "other", "Ubuntu:24.04", "openssl", "CVE-2026-8300", "critical", "SCAN-DUE")
	_, err := srv.store.DB().Exec("UPDATE remediation_items SET state = ?, accept_expires_at = ?",
		remediate.StateRiskAccepted, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	items, err := srv.remediate.AcceptancesDue(ctx, 14*24*time.Hour)
	if err != nil || len(items) != 1 {
		t.Fatalf("expiring items: %d, err %v", len(items), err)
	}
	if err := srv.fleet.Touch(ctx, id); err != nil {
		t.Fatal(err)
	}
}
