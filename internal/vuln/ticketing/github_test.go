package ticketing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeGitHub struct {
	mu            sync.Mutex
	requests      []string
	lastBody      map[string]any
	rateLimitOnce bool
	rateLimited   bool
	status        int
	delay         time.Duration
}

func (f *fakeGitHub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.delay > 0 {
			time.Sleep(f.delay)
		}
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		if f.status != 0 {
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(`{"message":"forced error"}`))
			return
		}
		if f.rateLimited || (f.rateLimitOnce && len(f.requests) <= 2) {
			if f.rateLimitOnce && len(f.requests) > 1 {
				// first request hit rate limit; second succeeds
			}
			if f.rateLimited {
				w.Header().Set("X-RateLimit-Remaining", "0")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
				return
			}
		}
		switch {
		case r.URL.Path == "/user":
			_, _ = w.Write([]byte(`{"id":11,"login":"guard-bot","name":"Guard Bot"}`))
		case r.URL.Path == "/user/repos":
			page := r.URL.Query().Get("page")
			if page == "2" {
				_, _ = w.Write([]byte(`[{"id":43,"name":"other","full_name":"acme/other","html_url":"https://github.com/acme/other","has_issues":true,"permissions":{"push":true}}]`))
				return
			}
			// Return a full page on page=1 only when pagination is requested in tests.
			_, _ = w.Write([]byte(`[{"id":42,"name":"app","full_name":"acme/app","html_url":"https://github.com/acme/app","has_issues":true,"permissions":{"push":true}}]`))
		case r.URL.Path == "/repos/acme/app":
			_, _ = w.Write([]byte(`{"id":42,"name":"app","full_name":"acme/app","html_url":"https://github.com/acme/app","has_issues":true,"archived":false,"permissions":{"push":true,"pull":true}}`))
		case strings.HasPrefix(r.URL.Path, "/users/"):
			login := strings.TrimPrefix(r.URL.Path, "/users/")
			if login == "alice" {
				_, _ = w.Write([]byte(`{"id":7,"login":"alice","name":"Alice Example"}`))
			} else {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			}
		case r.URL.Path == "/search/users":
			_, _ = w.Write([]byte(`{"items":[{"id":7,"login":"alice","name":"Alice Example"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.lastBody = body
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":100,"number":7,"state":"open","title":"test title","body":"body","html_url":"https://github.com/acme/app/issues/7","labels":[{"name":"security"}],"assignees":[{"id":7,"login":"alice","name":"Alice Example"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/7":
			_, _ = w.Write([]byte(`{"id":100,"number":7,"state":"open","title":"test title","body":"body","html_url":"https://github.com/acme/app/issues/7","labels":[{"name":"security"}],"assignees":[{"id":7,"login":"alice","name":"Alice Example"}]}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/issues/7":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.lastBody = body
			f.mu.Unlock()
			state := "open"
			if s, _ := body["state"].(string); s != "" {
				state = s
			}
			out, _ := json.Marshal(map[string]any{"id": 100, "number": 7, "state": state, "title": "test title", "body": "body", "html_url": "https://github.com/acme/app/issues/7"})
			_, _ = w.Write(out)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/7/comments":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))
		case r.URL.Path == "/search/issues":
			_, _ = w.Write([]byte(`{"items":[{"id":100,"number":7,"state":"open","title":"test title","body":"body <!-- clanker-guard:finding:abc -->","html_url":"https://github.com/acme/app/issues/7"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}
	})
}

func newTestGitHub(t *testing.T, f *fakeGitHub) (*GitHubClient, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	c, err := NewGitHubClient(GitHubConfig{BaseURL: srv.URL, Token: "ghp_test", Timeout: 2 * time.Second, AllowInsecureHTTP: true},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func TestGitHubProviderLifecycle(t *testing.T) {
	f := &fakeGitHub{}
	c, _ := newTestGitHub(t, f)
	if c.Name() != ProviderGitHub || !c.Capabilities().CloseReopen || !c.Capabilities().Comments {
		t.Fatalf("capabilities = %+v", c.Capabilities())
	}
	ctx := context.Background()
	if res := c.Verify(ctx, "acme/app"); !res.OK || !res.CanCreateIssues || res.Project == nil || res.Project.ID != 42 {
		t.Fatalf("verify = %+v", res)
	}
	projects, err := c.Projects(ctx, "", 50)
	if err != nil || len(projects) != 1 || projects[0].PathWithNamespace != "acme/app" {
		t.Fatalf("projects = %+v err=%v", projects, err)
	}
	u, err := c.FindUser(ctx, "alice")
	if err != nil || u.Username != "alice" || u.ID != 7 {
		t.Fatalf("find user = %+v err=%v", u, err)
	}
	users, err := c.SearchUsers(ctx, "ali")
	if err != nil || len(users) != 1 {
		t.Fatalf("users = %+v err=%v", users, err)
	}
	issue, err := c.CreateIssue(ctx, "acme/app", IssueInput{Title: "test title", Description: "body", Labels: "security,high", AssigneeNames: []string{"alice"}})
	if err != nil || issue.IID != 7 || issue.WebURL == "" || issue.Provider != ProviderGitHub || issue.State != "opened" {
		t.Fatalf("create = %+v err=%v", issue, err)
	}
	if f.lastBody["assignees"] == nil || f.lastBody["labels"] == nil {
		t.Fatalf("create body = %+v", f.lastBody)
	}
	if _, err := c.GetIssue(ctx, "acme/app", 7); err != nil {
		t.Fatalf("get: %v", err)
	}
	if _, err := c.UpdateIssue(ctx, "acme/app", 7, IssueInput{Title: "updated", Description: "new"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if issue, err := c.CloseIssue(ctx, "acme/app", 7); err != nil || issue.State != "closed" || issue.ProviderState != "closed" {
		t.Fatalf("close = %+v err=%v", issue, err)
	}
	if issue, err := c.ReopenIssue(ctx, "acme/app", 7); err != nil || issue.State != "opened" || issue.ProviderState != "open" {
		t.Fatalf("reopen = %+v err=%v", issue, err)
	}
	if err := c.AddComment(ctx, "acme/app", 7, "hello"); err != nil {
		t.Fatalf("comment: %v", err)
	}
	found, err := c.SearchIssues(ctx, "acme/app", MarkerSearch("abc"))
	if err != nil || len(found) != 1 || found[0].IID != 7 {
		t.Fatalf("search = %+v err=%v", found, err)
	}
}

func TestGitHubProviderErrorClassification(t *testing.T) {
	ctx := context.Background()
	t.Run("unauthorized", func(t *testing.T) {
		f := &fakeGitHub{status: http.StatusUnauthorized}
		c, _ := newTestGitHub(t, f)
		if _, err := c.GetIssue(ctx, "acme/app", 7); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing repo", func(t *testing.T) {
		f := &fakeGitHub{}
		c, _ := newTestGitHub(t, f)
		if _, err := c.Project(ctx, "acme/missing"); !errors.Is(err, ErrProjectMissing) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("rate limited", func(t *testing.T) {
		f := &fakeGitHub{status: http.StatusTooManyRequests}
		c, _ := newTestGitHub(t, f)
		if _, err := c.CreateIssue(ctx, "acme/app", IssueInput{Title: "x"}); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f := &fakeGitHub{delay: 150 * time.Millisecond}
		srv := httptest.NewServer(f.handler())
		t.Cleanup(srv.Close)
		c, err := NewGitHubClient(GitHubConfig{BaseURL: srv.URL, Token: "t", Timeout: 20 * time.Millisecond, AllowInsecureHTTP: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetIssue(ctx, "acme/app", 7); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("err = %v", err)
		}
	})
	if _, err := NewGitHubClient(GitHubConfig{BaseURL: "http://example.com", Token: "t"}, slog.New(slog.NewTextHandler(io.Discard, nil))); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("public http error = %v", err)
	}
	f := &fakeGitHub{}
	c, _ := newTestGitHub(t, f)
	if _, err := c.Project(ctx, "not-a-repo"); err == nil {
		t.Fatal("invalid repository identifier must be rejected")
	}
}
