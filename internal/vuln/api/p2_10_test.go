package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRemediationGroupsRespectFiltersAndActByItemIDs(t *testing.T) {
	srv := fleetServer(t)
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-9501", "high", "SCAN-P210-A")
	postReport(t, srv, "web02", "Ubuntu:24.04", "curl", "CVE-2026-9502", "medium", "SCAN-P210-B")

	var filtered struct {
		Items []struct {
			Asset   string   `json:"asset"`
			Produce string   `json:"product"`
			ItemIDs []string `json:"item_ids"`
		} `json:"items"`
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/remediation/groups?asset=web01", &filtered)
	if filtered.Total != 1 || filtered.Items[0].Asset != "web01" || len(filtered.Items[0].ItemIDs) != 1 {
		t.Fatalf("filtered groups = %+v", filtered)
	}
	// Act by explicit item_ids even when the group's fixed version differs
	// (desktop groups merge multiple per-CVE fixed versions).
	body, _ := json.Marshal(map[string]any{
		"asset": "web01", "product": "openssl", "fixed_version": "9.9.9",
		"item_ids": filtered.Items[0].ItemIDs, "action": "claim",
	})
	rec := request(t, srv.Handler(), "POST", "/api/remediation/groups/action", string(body), dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("group action = %d: %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Changed int `json:"changed"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if result.Changed != 1 {
		t.Fatalf("changed = %d, want 1", result.Changed)
	}
	var list struct {
		Items []struct {
			Asset string `json:"asset"`
			Owner string `json:"owner"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	if len(list.Items) != 1 || list.Items[0].Owner != "api-token" {
		t.Fatalf("item not claimed by id: %+v", list)
	}
}

func TestGitHubGroupTicketUsesProviderNeutralEndpoint(t *testing.T) {
	srv, fake, baseURL := githubAPIServer(t)
	h := srv.Handler()
	rec := request(t, h, "PUT", "/api/integrations/ticketing/github",
		`{"enabled":true,"url":"`+baseURL+`","token":"ghp_secret_test","repository":"acme/app","labels":["security"],"allow_insecure_http":true}`, dash())
	if rec.Code != 200 {
		t.Fatalf("configure github = %d: %s", rec.Code, rec.Body.String())
	}
	postReport(t, srv, "web01", "Ubuntu:24.04", "openssl", "CVE-2026-9601", "high", "SCAN-P210-GH")
	var items struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, h, "/api/remediation?asset=web01", &items)
	if len(items.Items) != 1 {
		t.Fatalf("remediation items = %+v", items)
	}
	body, _ := json.Marshal(map[string]any{
		"asset": "web01", "product": "openssl", "fixed_version": "1.0.1", "item_ids": []string{items.Items[0].ID},
	})
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/group-ticket", string(body), dash())
	if rec.Code != 200 {
		t.Fatalf("github group ticket = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"created":true`) || len(fake.bodies) != 1 {
		t.Fatalf("ticket response = %s fake bodies = %d", rec.Body.String(), len(fake.bodies))
	}
}

func TestAutomationRunValidatesJSONAndSavedMode(t *testing.T) {
	srv := newAIServer(t)
	rec := doJSON(t, srv.Handler(), http.MethodPost, "/api/settings/automation/run", "not-an-object", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// Saved policy defaults to manual; a request cannot switch to assisted.
	rec = doJSON(t, srv.Handler(), http.MethodPost, "/api/settings/automation/run",
		map[string]any{"mode": "assisted"}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "mode_mismatch") {
		t.Fatalf("mode switch = %d: %s", rec.Code, rec.Body.String())
	}
}
