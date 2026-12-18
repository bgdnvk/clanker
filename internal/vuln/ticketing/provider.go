package ticketing

import (
	"context"
	"errors"
	"strings"
)

// Provider names. Keep these stable: they are persisted on tickets and used to
// choose credentials and API adapters.
const (
	ProviderGitLab = "gitlab"
	ProviderGitHub = "github"
)

// ErrRateLimited means the provider asked us to slow down. It is returned with
// a human-readable retry hint; callers surface it as a provider error instead
// of retrying blindly.
var ErrRateLimited = errors.New("the ticketing provider rate limit was reached")

// Capabilities describes optional provider features. Shared business logic
// checks capabilities instead of switching on a provider name.
type Capabilities struct {
	Projects        bool `json:"projects"`
	Users           bool `json:"users"`
	Assignees       bool `json:"assignees"`
	Labels          bool `json:"labels"`
	Comments        bool `json:"comments"`
	CloseReopen     bool `json:"close_reopen"`
	Search          bool `json:"search"`
	MultipleTargets bool `json:"multiple_targets"`
}

// Provider is the vendor-neutral boundary implemented by each ticketing adapter.
// All operations take a string target identifier (a GitLab project id or a GitHub
// "owner/repo"); provider-specific ids and wire formats never leak into shared logic.
type Provider interface {
	Name() string
	Capabilities() Capabilities

	Verify(ctx context.Context, targetID string) VerifyResult
	Projects(ctx context.Context, search string, limit int) ([]Project, error)
	Project(ctx context.Context, targetID string) (Project, error)
	SearchUsers(ctx context.Context, search string) ([]User, error)
	FindUser(ctx context.Context, query string) (User, error)

	CreateIssue(ctx context.Context, targetID string, in IssueInput) (Issue, error)
	GetIssue(ctx context.Context, targetID string, number int) (Issue, error)
	UpdateIssue(ctx context.Context, targetID string, number int, in IssueInput) (Issue, error)
	CloseIssue(ctx context.Context, targetID string, number int) (Issue, error)
	ReopenIssue(ctx context.Context, targetID string, number int) (Issue, error)
	AddComment(ctx context.Context, targetID string, number int, body string) error
	SearchIssues(ctx context.Context, targetID string, search string) ([]Issue, error)
}

// NormalizeState maps provider status words to the two states the dashboard
// understands. GitLab uses opened/closed; GitHub uses open/closed.
func NormalizeState(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "closed", "done", "resolved":
		return "closed"
	default:
		return "opened"
	}
}

// targetIDForProject returns the legacy GitLab project id as a target string.
func targetIDForProject(projectID int) string {
	if projectID <= 0 {
		return ""
	}
	return itoa(projectID)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ProviderInfo is the UI-safe description of one configured integration.
type ProviderInfo struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	Capabilities Capabilities `json:"capabilities"`
	Ready        bool         `json:"ready"`
	Blocked      string       `json:"blocked,omitempty"`
}
