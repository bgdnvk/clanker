package ticketing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/outbound"
)

// GitHubConfig is everything the GitHub Issues client needs.
type GitHubConfig struct {
	BaseURL           string
	Token             string
	Timeout           time.Duration
	AllowInsecureHTTP bool
}

// GitHubClient talks to the GitHub REST API (or a GitHub Enterprise API origin).
// It implements the vendor-neutral Provider interface.
type GitHubClient struct {
	base    *url.URL
	token   string
	http    *http.Client
	log     *slog.Logger
	timeout time.Duration
}

var githubRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// NewGitHubClient validates the destination and builds a client.
func NewGitHubClient(cfg GitHubConfig, log *slog.Logger) (*GitHubClient, error) {
	raw := strings.TrimSpace(cfg.BaseURL)
	if raw == "" {
		raw = DefaultGitHubAPIURL
	}
	base, resolved, err := validateGitHubBaseURLResolved(raw, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > time.Minute {
		timeout = time.Minute
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	origin := base.Scheme + "://" + base.Host
	client := outbound.ClientFor(resolved, timeout, func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme+"://"+req.URL.Host != origin {
			return fmt.Errorf("refusing to follow a redirect to %s", req.URL.Host)
		}
		return nil
	})
	return &GitHubClient{
		base:    base,
		token:   cfg.Token,
		log:     log,
		timeout: timeout,
		http:    client,
	}, nil
}

func validateGitHubBaseURL(raw string, allowInsecure bool) (*url.URL, error) {
	u, _, err := validateGitHubBaseURLResolved(raw, allowInsecure)
	return u, err
}

func validateGitHubBaseURLResolved(raw string, allowInsecure bool) (*url.URL, outbound.Resolved, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, outbound.Resolved{}, ErrNotConfigured
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, outbound.Resolved{}, fmt.Errorf("GitHub API URL is not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, outbound.Resolved{}, fmt.Errorf("GitHub API URL must start with http:// or https://")
	}
	if u.Host == "" {
		return nil, outbound.Resolved{}, errors.New("GitHub API URL has no host")
	}
	if u.User != nil {
		return nil, outbound.Resolved{}, errors.New("GitHub API URL must not embed credentials; use the token field")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, outbound.Resolved{}, errors.New("GitHub API URL must not include a query or fragment")
	}
	res, err := outbound.ValidateAndResolve(context.Background(), raw, outbound.Policy{
		AllowPlainHTTP:           allowInsecure,
		PlainHTTPRequiresPrivate: true,
		AllowPrivate:             true,
		AllowLoopback:            true,
	})
	if err != nil {
		switch {
		case errors.Is(err, outbound.ErrInsecure):
			return nil, res, fmt.Errorf("%w: %v", ErrInsecureURL, err)
		case errors.Is(err, outbound.ErrUnreachable):
			if u.Scheme == "http" {
				return nil, res, fmt.Errorf("%w: plain HTTP is only permitted for a private address and %s did not resolve",
					ErrInsecureURL, u.Hostname())
			}
			return nil, res, fmt.Errorf("%w: %v", ErrUnreachable, err)
		default:
			return nil, res, err
		}
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	res.URL = u
	return u, res, nil
}

func (c *GitHubClient) Name() string { return ProviderGitHub }

func (c *GitHubClient) Capabilities() Capabilities {
	return Capabilities{Projects: true, Users: true, Assignees: true, Labels: true,
		Comments: true, CloseReopen: true, Search: true, MultipleTargets: true}
}

func (c *GitHubClient) apiURL(path string) string {
	return c.base.String() + path
}

func (c *GitHubClient) do(ctx context.Context, method, path string, body any, out any) (http.Header, error) {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	attempts := 2
	if method != http.MethodGet {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		ctxReq, cancel := context.WithTimeout(ctx, c.timeout)
		req, err := http.NewRequestWithContext(ctxReq, method, c.apiURL(path), reader)
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		start := time.Now()
		res, err := c.http.Do(req)
		duration := time.Since(start).Milliseconds()
		if err != nil {
			cancel()
			c.log.Warn("github request failed", "method", method, "path", path, "duration_ms", duration, "err", err)
			lastErr = fmt.Errorf("%w: %s", ErrUnreachable, redactToken(err.Error(), c.token))
			if attempt+1 < attempts && ctx.Err() == nil {
				continue
			}
			return nil, lastErr
		}
		payload, rerr := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		headers := res.Header.Clone()
		res.Body.Close()
		cancel()
		if rerr != nil {
			return nil, fmt.Errorf("%w: reading the response failed", ErrUnreachable)
		}
		c.log.Debug("github request", "method", method, "path", path, "status", res.StatusCode, "duration_ms", duration)
		if res.StatusCode < 200 || res.StatusCode > 299 {
			err := classifyGitHub(res.StatusCode, payload, headers)
			lastErr = err
			retry := false
			if attempt+1 < attempts {
				if errors.Is(err, ErrRateLimited) || res.StatusCode >= 500 {
					delay := githubRetryDelay(headers)
					if delay >= 0 && delay <= time.Second {
						select {
						case <-ctx.Done():
							return nil, ctx.Err()
						case <-time.After(delay):
							retry = true
						}
					}
				}
			}
			if !retry {
				return headers, err
			}
			// Reset reader for a replayable GET.
			if body != nil {
				return headers, err
			}
			continue
		}
		if out != nil && len(payload) > 0 {
			if err := json.Unmarshal(payload, out); err != nil {
				return headers, fmt.Errorf("GitHub returned a response this client cannot read: %w", err)
			}
		}
		return headers, nil
	}
	return nil, lastErr
}

func redactToken(s, token string) string {
	if token != "" {
		s = strings.ReplaceAll(s, token, "<redacted>")
	}
	return s
}

func githubRetryDelay(h http.Header) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		if v := strings.TrimSpace(h.Get("X-RateLimit-Reset")); v != "" {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
				d := time.Until(time.Unix(ts, 0))
				if d > 0 {
					return d
				}
			}
		}
	}
	return 100 * time.Millisecond
}

func classifyGitHub(status int, payload []byte, headers http.Header) error {
	msg := githubMessage(payload)
	apiErr := &APIError{Status: status, Message: msg, Provider: ProviderGitHub}
	rateLimited := status == http.StatusTooManyRequests ||
		(status == http.StatusForbidden && (headers.Get("X-RateLimit-Remaining") == "0" ||
			strings.Contains(strings.ToLower(msg), "rate limit") || headers.Get("Retry-After") != ""))
	if rateLimited {
		retry := headers.Get("Retry-After")
		if retry != "" {
			return fmt.Errorf("%w: %w (retry after %ss)", ErrRateLimited, apiErr, retry)
		}
		return fmt.Errorf("%w: %w", ErrRateLimited, apiErr)
	}
	switch status {
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: %w", ErrUnauthorized, apiErr)
	case http.StatusForbidden:
		return fmt.Errorf("%w: %w", ErrForbidden, apiErr)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrProjectMissing, apiErr)
	default:
		return apiErr
	}
}

func githubMessage(payload []byte) string {
	var body struct {
		Message string `json:"message"`
		Errors  []any  `json:"errors"`
	}
	if err := json.Unmarshal(payload, &body); err == nil {
		if body.Message != "" {
			if len(body.Errors) > 0 {
				return truncate(body.Message+": "+fmt.Sprint(body.Errors), 300)
			}
			return truncate(body.Message, 300)
		}
	}
	s := strings.TrimSpace(string(payload))
	if s == "" {
		return "no message"
	}
	return truncate(s, 300)
}

func parseGitHubRepo(target string) (string, error) {
	t := strings.TrimSpace(target)
	if !githubRepoPattern.MatchString(t) {
		return "", fmt.Errorf("invalid GitHub repository %q (expected owner/repo)", target)
	}
	return t, nil
}

type githubRepo struct {
	ID            int             `json:"id"`
	Name          string          `json:"name"`
	FullName      string          `json:"full_name"`
	HTMLURL       string          `json:"html_url"`
	HasIssues     bool            `json:"has_issues"`
	Archived      bool            `json:"archived"`
	Permissions   map[string]bool `json:"permissions"`
	DefaultBranch string          `json:"default_branch"`
}

func (r githubRepo) project() Project {
	p := Project{ID: r.ID, Name: r.Name, PathWithNamespace: r.FullName, WebURL: r.HTMLURL,
		IssuesEnabled: r.HasIssues && !r.Archived, Provider: ProviderGitHub}
	level := 0
	for key, val := range r.Permissions {
		if !val {
			continue
		}
		switch key {
		case "admin":
			if level < 50 {
				level = 50
			}
		case "maintain":
			if level < 40 {
				level = 40
			}
		case "push":
			if level < 30 {
				level = 30
			}
		case "triage":
			if level < 25 {
				level = 25
			}
		case "pull":
			if level < 20 {
				level = 20
			}
		}
	}
	if level > 0 {
		p.Permissions.ProjectAccess = &struct {
			AccessLevel int `json:"access_level"`
		}{AccessLevel: level}
	}
	return p
}

type githubUser struct {
	ID    int    `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
}

func (u githubUser) user() User {
	name := u.Name
	if name == "" {
		name = u.Login
	}
	return User{ID: u.ID, Username: u.Login, Name: name}
}

type githubIssue struct {
	ID      int    `json:"id"`
	Number  int    `json:"number"`
	State   string `json:"state"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
	Labels  []struct {
		Name string `json:"name"`
	} `json:"labels"`
	Assignees []githubUser `json:"assignees"`
}

func (c *GitHubClient) stampIssue(i githubIssue, target string) Issue {
	out := Issue{ID: i.ID, IID: i.Number, Provider: ProviderGitHub, ProviderState: i.State,
		TargetID: target, Title: i.Title, State: NormalizeState(i.State), WebURL: i.HTMLURL,
		Description: i.Body}
	for _, l := range i.Labels {
		out.Labels = append(out.Labels, l.Name)
	}
	for _, a := range i.Assignees {
		out.Assignees = append(out.Assignees, struct {
			ID       int    `json:"id"`
			Username string `json:"username"`
			Name     string `json:"name"`
		}{ID: a.ID, Username: a.Login, Name: a.Name})
	}
	return out
}

func (c *GitHubClient) Verify(ctx context.Context, targetID string) VerifyResult {
	res := VerifyResult{Checks: []Check{}}
	fail := func(name string, err error) VerifyResult {
		res.Checks = append(res.Checks, Check{Name: name, OK: false, Detail: humanError(err)})
		res.OK = false
		res.Summary = summaryFor(err)
		return res
	}
	u, err := c.CurrentUser(ctx)
	if err != nil {
		return fail("Server reachable and authenticated", err)
	}
	res.Version = "GitHub API"
	res.User = u.Username
	res.Checks = append(res.Checks, Check{Name: "Server reachable and authenticated", OK: true, Detail: "GitHub API"})
	res.Checks = append(res.Checks, Check{Name: "Access token identifies a user", OK: true, Detail: "@" + u.Username})
	if strings.TrimSpace(targetID) == "" {
		res.Checks = append(res.Checks, Check{Name: "Repository selected", OK: false, Detail: "no repository configured yet"})
		res.Summary = "Choose a destination repository to finish setup."
		return res
	}
	repo, err := c.Project(ctx, targetID)
	if err != nil {
		return fail("Destination repository is readable", err)
	}
	res.Project = &repo
	res.Checks = append(res.Checks, Check{Name: "Destination repository is readable", OK: true, Detail: repo.PathWithNamespace})
	if !repo.IssuesEnabled {
		res.Checks = append(res.Checks, Check{Name: "Issues are enabled in the repository", OK: false,
			Detail: "issues are disabled or the repository is archived; enable them or choose another repository"})
		res.Summary = "Issues are disabled in that repository."
		return res
	}
	res.Checks = append(res.Checks, Check{Name: "Issues are enabled in the repository", OK: true})
	switch level := repo.AccessLevel(); {
	case level == 0:
		res.Checks = append(res.Checks, Check{Name: "Token may create issues", OK: true, Warning: true,
			Detail: "GitHub did not report repository permissions; issue creation itself is unproven until a ticket is created"})
		res.CanCreateIssues = true
	case level >= 25:
		res.Checks = append(res.Checks, Check{Name: "Token may create issues", OK: true,
			Detail: fmt.Sprintf("repository permission level %d in %s", level, repo.PathWithNamespace)})
		res.CanCreateIssues = true
	default:
		res.Checks = append(res.Checks, Check{Name: "Token may create issues", OK: false,
			Detail: "the token has read-only repository permissions; issues: write (or push/triage) is required"})
		res.OK = false
		res.Summary = "The token can read the repository but cannot create issues there."
		return res
	}
	res.OK = true
	res.Summary = "Connected and authenticated. Permissions look sufficient; no issue was created."
	return res
}

func (c *GitHubClient) CurrentUser(ctx context.Context) (User, error) {
	var u githubUser
	if _, err := c.do(ctx, http.MethodGet, "/user", nil, &u); err != nil {
		return User{}, err
	}
	return u.user(), nil
}

func (c *GitHubClient) Projects(ctx context.Context, search string, limit int) ([]Project, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	out := []Project{}
	perPage := limit
	page := 1
	for len(out) < limit {
		path := fmt.Sprintf("/user/repos?affiliation=owner,collaborator,organization_member&sort=updated&per_page=%d&page=%d", perPage, page)
		var repos []githubRepo
		headers, err := c.do(ctx, http.MethodGet, path, nil, &repos)
		if err != nil {
			return nil, err
		}
		for _, r := range repos {
			p := r.project()
			if search != "" && !strings.Contains(strings.ToLower(p.PathWithNamespace+" "+p.Name), strings.ToLower(search)) {
				continue
			}
			out = append(out, p)
			if len(out) >= limit {
				break
			}
		}
		if len(out) >= limit || len(repos) < perPage || !githubHasNextLink(headers) {
			break
		}
		page++
	}
	return out, nil
}

func githubHasNextLink(h http.Header) bool {
	for _, part := range strings.Split(h.Get("Link"), ",") {
		if strings.Contains(part, `rel="next"`) {
			return true
		}
	}
	return false
}

func (c *GitHubClient) Project(ctx context.Context, targetID string) (Project, error) {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return Project{}, err
	}
	parts := strings.SplitN(repo, "/", 2)
	var out githubRepo
	if _, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1]), nil, &out); err != nil {
		return Project{}, err
	}
	if out.FullName == "" {
		out.FullName = repo
	}
	return out.project(), nil
}

func (c *GitHubClient) SearchUsers(ctx context.Context, search string) ([]User, error) {
	q := strings.TrimSpace(search)
	if q == "" {
		return []User{}, nil
	}
	var res struct {
		Items []githubUser `json:"items"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/search/users?per_page=25&q="+url.QueryEscape(q), nil, &res); err != nil {
		return nil, err
	}
	out := make([]User, 0, len(res.Items))
	for _, u := range res.Items {
		out = append(out, u.user())
	}
	return out, nil
}

func (c *GitHubClient) FindUser(ctx context.Context, query string) (User, error) {
	q := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(query), "@"))
	if q == "" {
		return User{}, errors.New("no username given")
	}
	var u githubUser
	_, err := c.do(ctx, http.MethodGet, "/users/"+url.PathEscape(q), nil, &u)
	if err == nil && u.Login != "" {
		return u.user(), nil
	}
	if err != nil && !errors.Is(err, ErrProjectMissing) {
		return User{}, err
	}
	var search struct {
		Items []githubUser `json:"items"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/search/users?per_page=25&q="+url.QueryEscape(q), nil, &search); err != nil {
		return User{}, err
	}
	var exact []User
	for _, item := range search.Items {
		u := item.user()
		if strings.EqualFold(u.Username, q) || strings.EqualFold(u.Name, q) {
			exact = append(exact, u)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	if len(search.Items) == 1 && len(exact) == 0 {
		return search.Items[0].user(), nil
	}
	if len(search.Items) == 0 {
		return User{}, fmt.Errorf("no GitHub user named %q is visible to this token", q)
	}
	if len(exact) > 1 {
		return User{}, fmt.Errorf("GitHub user %q is ambiguous; use the exact username", q)
	}
	names := make([]string, 0, min(len(search.Items), 5))
	for _, item := range search.Items {
		if len(names) == 5 {
			break
		}
		names = append(names, "@"+item.Login)
	}
	return User{}, fmt.Errorf("GitHub user %q is ambiguous: matches %s; use the exact username", q, strings.Join(names, ", "))
}

func (c *GitHubClient) CreateIssue(ctx context.Context, targetID string, in IssueInput) (Issue, error) {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return Issue{}, err
	}
	if strings.TrimSpace(in.Title) == "" {
		return Issue{}, errors.New("an issue needs a title")
	}
	parts := strings.SplitN(repo, "/", 2)
	body := map[string]any{"title": in.Title, "body": in.Description}
	if labels := splitLabels(in.Labels); len(labels) > 0 {
		body["labels"] = labels
	}
	if assignees := cleanStrings(in.AssigneeNames); len(assignees) > 0 {
		body["assignees"] = assignees
	}
	var out githubIssue
	if _, err := c.do(ctx, http.MethodPost, "/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1])+"/issues", body, &out); err != nil {
		return Issue{}, err
	}
	return c.stampIssue(out, repo), nil
}

func (c *GitHubClient) GetIssue(ctx context.Context, targetID string, number int) (Issue, error) {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return Issue{}, err
	}
	parts := strings.SplitN(repo, "/", 2)
	var out githubIssue
	if _, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1])+"/issues/"+strconv.Itoa(number), nil, &out); err != nil {
		return Issue{}, err
	}
	return c.stampIssue(out, repo), nil
}

func (c *GitHubClient) UpdateIssue(ctx context.Context, targetID string, number int, in IssueInput) (Issue, error) {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return Issue{}, err
	}
	parts := strings.SplitN(repo, "/", 2)
	body := map[string]any{"title": in.Title, "body": in.Description}
	if labels := splitLabels(in.Labels); len(labels) > 0 {
		body["labels"] = labels
	}
	if assignees := cleanStrings(in.AssigneeNames); len(assignees) > 0 {
		body["assignees"] = assignees
	}
	var out githubIssue
	if _, err := c.do(ctx, http.MethodPatch, "/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1])+"/issues/"+strconv.Itoa(number), body, &out); err != nil {
		return Issue{}, err
	}
	return c.stampIssue(out, repo), nil
}

func (c *GitHubClient) setState(ctx context.Context, targetID string, number int, state string) (Issue, error) {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return Issue{}, err
	}
	parts := strings.SplitN(repo, "/", 2)
	var out githubIssue
	if _, err := c.do(ctx, http.MethodPatch, "/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1])+"/issues/"+strconv.Itoa(number),
		map[string]string{"state": state}, &out); err != nil {
		return Issue{}, err
	}
	return c.stampIssue(out, repo), nil
}

func (c *GitHubClient) CloseIssue(ctx context.Context, targetID string, number int) (Issue, error) {
	return c.setState(ctx, targetID, number, "closed")
}

func (c *GitHubClient) ReopenIssue(ctx context.Context, targetID string, number int) (Issue, error) {
	return c.setState(ctx, targetID, number, "open")
}

func (c *GitHubClient) AddComment(ctx context.Context, targetID string, number int, body string) error {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("a comment needs a body")
	}
	parts := strings.SplitN(repo, "/", 2)
	_, err = c.do(ctx, http.MethodPost, "/repos/"+url.PathEscape(parts[0])+"/"+url.PathEscape(parts[1])+"/issues/"+strconv.Itoa(number)+"/comments",
		map[string]string{"body": body}, nil)
	return err
}

func (c *GitHubClient) SearchIssues(ctx context.Context, targetID string, search string) ([]Issue, error) {
	repo, err := parseGitHubRepo(targetID)
	if err != nil {
		return nil, err
	}
	q := fmt.Sprintf("repo:%s %q in:body", repo, strings.TrimSpace(search))
	var res struct {
		Items []githubIssue `json:"items"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/search/issues?per_page=20&q="+url.QueryEscape(q), nil, &res); err != nil {
		return nil, err
	}
	out := make([]Issue, 0, len(res.Items))
	for _, item := range res.Items {
		out = append(out, c.stampIssue(item, repo))
	}
	return out, nil
}

func splitLabels(labels string) []string {
	var out []string
	for _, l := range strings.Split(labels, ",") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func cleanStrings(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(strings.TrimPrefix(s, "@"))
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	return out
}

// ValidateGitHubBaseURL validates an operator-configured GitHub API origin.
func ValidateGitHubBaseURL(raw string, allowInsecure bool) (*url.URL, error) {
	return validateGitHubBaseURL(raw, allowInsecure)
}
