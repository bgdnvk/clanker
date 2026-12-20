package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeGitHubIntegration struct {
	mu     sync.Mutex
	bodies []map[string]any
	state  string
}

func (f *fakeGitHubIntegration) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user":
			_, _ = w.Write([]byte(`{"id":11,"login":"guard-bot","name":"Guard Bot"}`))
		case r.URL.Path == "/repos/acme/app":
			_, _ = w.Write([]byte(`{"id":42,"name":"app","full_name":"acme/app","html_url":"https://github.com/acme/app","has_issues":true,"permissions":{"push":true}}`))
		case r.URL.Path == "/user/repos":
			_, _ = w.Write([]byte(`[{"id":42,"name":"app","full_name":"acme/app","html_url":"https://github.com/acme/app","has_issues":true,"permissions":{"push":true}}]`))
		case r.URL.Path == "/users/alice":
			_, _ = w.Write([]byte(`{"id":7,"login":"alice","name":"Alice Example"}`))
		case r.URL.Path == "/search/users":
			_, _ = w.Write([]byte(`{"items":[{"id":7,"login":"alice","name":"Alice Example"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.bodies = append(f.bodies, body)
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":100,"number":7,"state":"open","title":"t","body":"b","html_url":"https://github.com/acme/app/issues/7","labels":[{"name":"security"}],"assignees":[{"id":7,"login":"alice","name":"Alice Example"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/7":
			state := f.state
			if state == "" {
				state = "open"
			}
			_, _ = w.Write([]byte(`{"id":100,"number":7,"state":"` + state + `","title":"t","body":"b","html_url":"https://github.com/acme/app/issues/7"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/issues/7":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if s, _ := body["state"].(string); s != "" {
				f.state = s
			}
			state := f.state
			if state == "" {
				state = "open"
			}
			_, _ = w.Write([]byte(`{"id":100,"number":7,"state":"` + state + `","title":"t","body":"b","html_url":"https://github.com/acme/app/issues/7"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/7/comments":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}
	})
}

func githubAPIServer(t *testing.T) (*Server, *fakeGitHubIntegration, string) {
	t.Helper()
	fake := &fakeGitHubIntegration{}
	gh := httptest.NewServer(fake.handler())
	t.Cleanup(gh.Close)
	srv, err := New(Options{
		DisableBackgroundJobs: true,
		CachePath:             filepath.Join(t.TempDir(), "intel.db"),
		ToolVersion:           "0.1.0",
		Token:                 "dash-token",
		GitLabPath:            filepath.Join(t.TempDir(), "gitlab.json"),
		GitHubPath:            filepath.Join(t.TempDir(), "github.json"),
		Getenv:                func(string) string { return "" },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv, fake, gh.URL
}

func TestGitHubTicketingAPIEndToEnd(t *testing.T) {
	srv, fake, baseURL := githubAPIServer(t)
	h := srv.Handler()

	// Configure through the vendor-neutral route; the token must never come back.
	rec := request(t, h, "PUT", "/api/integrations/ticketing/github",
		`{"enabled":true,"url":"`+baseURL+`","token":"ghp_secret_test","repository":"acme/app","labels":["security"],"allow_insecure_http":true}`, dash())
	if rec.Code != 200 {
		t.Fatalf("configure = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ghp_secret_test") {
		t.Fatal("GitHub token leaked in configuration response")
	}
	var cfg map[string]any
	dashGet(t, h, "/api/integrations/ticketing/github", &cfg)
	if cfg["token_set"] != true || cfg["ready"] != true || cfg["repository"] != "acme/app" || cfg["provider"] != "github" {
		t.Fatalf("config view = %+v", cfg)
	}
	if strings.Contains(strings.Join([]string{rec.Body.String()}, ""), "ghp_secret_test") {
		t.Fatal("token leaked")
	}

	// Connection test, projects, users.
	var verify struct {
		OK              bool `json:"ok"`
		CanCreateIssues bool `json:"can_create_issues"`
		Checks          []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"checks"`
	}
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/test", `{}`, dash())
	if rec.Code != 200 {
		t.Fatalf("test = %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &verify)
	if !verify.OK || !verify.CanCreateIssues || len(verify.Checks) != 5 {
		t.Fatalf("verify = %+v", verify)
	}
	var projects struct {
		Total int
		Items []struct {
			ID                int
			PathWithNamespace string `json:"path_with_namespace"`
		}
	}
	dashGet(t, h, "/api/integrations/ticketing/github/projects", &projects)
	if projects.Total != 1 || projects.Items[0].PathWithNamespace != "acme/app" {
		t.Fatalf("projects = %+v", projects)
	}
	var users struct {
		Total int
		Items []struct{ Username string }
	}
	dashGet(t, h, "/api/integrations/ticketing/github/users?search=ali", &users)
	if users.Total != 1 || users.Items[0].Username != "alice" {
		t.Fatalf("users = %+v", users)
	}

	// Preview and create ticket from a seeded finding.
	findingID := seedFinding(t, srv)
	body, _ := json.Marshal(map[string]any{"finding_id": findingID})
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/preview", string(body), dash())
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "# Security remediation") {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body.String())
	}
	createBody, _ := json.Marshal(map[string]any{"finding_id": findingID, "repository": "acme/app", "assignee": "alice"})
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/tickets", string(createBody), dash())
	if rec.Code != 200 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Ticket struct {
			ID             string `json:"id"`
			Provider       string `json:"provider"`
			ExternalNumber int    `json:"external_number"`
			IssueIID       int    `json:"issue_iid"`
			IssueURL       string `json:"issue_url"`
			State          string `json:"state"`
		} `json:"ticket"`
		Created bool `json:"created"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if !created.Created || created.Ticket.Provider != "github" || created.Ticket.ExternalNumber != 7 || created.Ticket.State != "opened" {
		t.Fatalf("created = %+v %s", created, rec.Body.String())
	}
	if len(fake.bodies) != 1 || fake.bodies[0]["assignees"] == nil {
		t.Fatalf("GitHub issue request body = %+v", fake.bodies)
	}

	// The finding detail returns the linked ticket.
	var detail struct {
		GitLabTickets []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
		} `json:"gitlab_tickets"`
	}
	dashGet(t, h, "/api/vulnerabilities/"+findingID, &detail)
	if len(detail.GitLabTickets) != 1 || detail.GitLabTickets[0].Provider != "github" {
		t.Fatalf("detail tickets = %+v", detail.GitLabTickets)
	}

	// Refresh, close, reopen, comment.
	id := created.Ticket.ID
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/tickets/"+id+"/refresh", `{}`, dash())
	if rec.Code != 200 {
		t.Fatalf("refresh = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/tickets/"+id+"/close", `{}`, dash())
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"state":"closed"`) {
		t.Fatalf("close = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/tickets/"+id+"/reopen", `{}`, dash())
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"state":"opened"`) {
		t.Fatalf("reopen = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, h, "POST", "/api/integrations/ticketing/github/tickets/"+id+"/comments", `{"body":"checking"}`, dash())
	if rec.Code != 200 {
		t.Fatalf("comment = %d %s", rec.Code, rec.Body.String())
	}
}

func TestTicketingProviderCatalogueAndAuthentication(t *testing.T) {
	srv, _, _ := githubAPIServer(t)
	h := srv.Handler()
	// Generic ticketing routes sit behind the dashboard credential.
	for _, path := range []string{
		"/api/integrations/ticketing/providers",
		"/api/integrations/ticketing/github",
		"/api/integrations/ticketing/github/tickets",
	} {
		rec := request(t, h, "GET", path, "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without credentials = %d, want 401", path, rec.Code)
		}
	}
	var res struct {
		Total int `json:"total"`
		Items []struct {
			ID           string          `json:"id"`
			Ready        bool            `json:"ready"`
			Capabilities map[string]bool `json:"capabilities"`
		} `json:"items"`
	}
	dashGet(t, h, "/api/integrations/ticketing/providers", &res)
	if res.Total != 2 || len(res.Items) != 2 {
		t.Fatalf("providers = %+v", res)
	}
	seen := map[string]bool{}
	for _, p := range res.Items {
		seen[p.ID] = true
		if !p.Capabilities["comments"] || !p.Capabilities["close_reopen"] || !p.Capabilities["search"] {
			t.Fatalf("provider %s capabilities = %+v", p.ID, p.Capabilities)
		}
	}
	if !seen["gitlab"] || !seen["github"] {
		t.Fatalf("missing provider: %+v", res.Items)
	}
}

func TestGenericGitLabRouteDelegatesForBackwardCompatibility(t *testing.T) {
	srv, _, baseURL := gitlabServer(t)
	configureGitLab(t, srv, baseURL)
	var cfg map[string]any
	dashGet(t, srv.Handler(), "/api/integrations/ticketing/gitlab", &cfg)
	if cfg["ready"] != true || cfg["token_set"] != true {
		t.Fatalf("generic GitLab config = %+v", cfg)
	}
	findingID := seedFinding(t, srv)
	body := `{"finding_id":"` + findingID + `"}`
	rec := request(t, srv.Handler(), "POST", "/api/integrations/ticketing/gitlab/preview", body, dash())
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Security remediation") {
		t.Fatalf("generic GitLab preview = %d %s", rec.Code, rec.Body.String())
	}
}

func TestGitHubLinkExistingTicket(t *testing.T) {
	srv, _, baseURL := githubAPIServer(t)
	h := srv.Handler()
	body := `{"enabled":true,"url":"` + baseURL + `","token":"ghp_secret","repository":"acme/app","allow_insecure_http":true}`
	if rec := request(t, h, "PUT", "/api/integrations/ticketing/github", body, dash()); rec.Code != 200 {
		t.Fatalf("configure = %d %s", rec.Code, rec.Body.String())
	}
	findingID := seedFinding(t, srv)
	linkBody := `{"finding_id":"` + findingID + `","external_number":7,"repository":"acme/app"}`
	rec := request(t, h, "POST", "/api/integrations/ticketing/github/tickets/link", linkBody, dash())
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"external_number":7`) || !strings.Contains(rec.Body.String(), `"provider":"github"`) {
		t.Fatalf("link = %d %s", rec.Code, rec.Body.String())
	}
}
