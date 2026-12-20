package ticketing

import (
	"context"
	"fmt"
	"strconv"
)

// gitlabProvider adapts the existing GitLab client to the vendor-neutral
// Provider interface. It owns all GitLab-specific target-id and wire-format
// details, so shared remediation logic never imports them.
type gitlabProvider struct {
	client *Client
}

// NewGitLabProvider returns a Provider backed by a configured GitLab client.
func NewGitLabProvider(client *Client) Provider {
	return &gitlabProvider{client: client}
}

func (p *gitlabProvider) Name() string { return ProviderGitLab }

func (p *gitlabProvider) Capabilities() Capabilities {
	return Capabilities{Projects: true, Users: true, Assignees: true, Labels: true,
		Comments: true, CloseReopen: true, Search: true, MultipleTargets: true}
}

func (p *gitlabProvider) projectID(targetID string) (int, error) {
	id, err := strconv.Atoi(targetID)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid GitLab project id %q", targetID)
	}
	return id, nil
}

func (p *gitlabProvider) stamp(issue Issue) Issue {
	issue.Provider = ProviderGitLab
	if issue.ProviderState == "" {
		issue.ProviderState = issue.State
	}
	issue.State = NormalizeState(issue.State)
	return issue
}

func (p *gitlabProvider) Verify(ctx context.Context, targetID string) VerifyResult {
	id, _ := strconv.Atoi(targetID)
	res := p.client.Verify(ctx, id)
	if res.Project != nil {
		res.Project.Provider = ProviderGitLab
	}
	return res
}

func (p *gitlabProvider) Projects(ctx context.Context, search string, limit int) ([]Project, error) {
	out, err := p.client.Projects(ctx, search, limit)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Provider = ProviderGitLab
	}
	return out, nil
}

func (p *gitlabProvider) Project(ctx context.Context, targetID string) (Project, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return Project{}, err
	}
	pr, err := p.client.Project(ctx, id)
	if err != nil {
		return Project{}, err
	}
	pr.Provider = ProviderGitLab
	return pr, nil
}

func (p *gitlabProvider) SearchUsers(ctx context.Context, search string) ([]User, error) {
	return p.client.SearchUsers(ctx, search)
}

func (p *gitlabProvider) FindUser(ctx context.Context, query string) (User, error) {
	return p.client.FindUser(ctx, query)
}

func (p *gitlabProvider) CreateIssue(ctx context.Context, targetID string, in IssueInput) (Issue, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return Issue{}, err
	}
	issue, err := p.client.CreateIssue(ctx, id, in)
	if err != nil {
		return Issue{}, err
	}
	issue.TargetID = targetID
	issue.ProjectID = id
	return p.stamp(issue), nil
}

func (p *gitlabProvider) GetIssue(ctx context.Context, targetID string, number int) (Issue, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return Issue{}, err
	}
	issue, err := p.client.Issue(ctx, id, number)
	if err != nil {
		return Issue{}, err
	}
	issue.TargetID = targetID
	issue.ProjectID = id
	return p.stamp(issue), nil
}

func (p *gitlabProvider) UpdateIssue(ctx context.Context, targetID string, number int, in IssueInput) (Issue, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return Issue{}, err
	}
	issue, err := p.client.UpdateIssue(ctx, id, number, in)
	if err != nil {
		return Issue{}, err
	}
	issue.TargetID = targetID
	issue.ProjectID = id
	return p.stamp(issue), nil
}

func (p *gitlabProvider) CloseIssue(ctx context.Context, targetID string, number int) (Issue, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return Issue{}, err
	}
	issue, err := p.client.CloseIssue(ctx, id, number)
	if err != nil {
		return Issue{}, err
	}
	issue.TargetID = targetID
	issue.ProjectID = id
	return p.stamp(issue), nil
}

func (p *gitlabProvider) ReopenIssue(ctx context.Context, targetID string, number int) (Issue, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return Issue{}, err
	}
	issue, err := p.client.ReopenIssue(ctx, id, number)
	if err != nil {
		return Issue{}, err
	}
	issue.TargetID = targetID
	issue.ProjectID = id
	return p.stamp(issue), nil
}

func (p *gitlabProvider) AddComment(ctx context.Context, targetID string, number int, body string) error {
	id, err := p.projectID(targetID)
	if err != nil {
		return err
	}
	return p.client.AddComment(ctx, id, number, body)
}

func (p *gitlabProvider) SearchIssues(ctx context.Context, targetID string, search string) ([]Issue, error) {
	id, err := p.projectID(targetID)
	if err != nil {
		return nil, err
	}
	issues, err := p.client.SearchIssues(ctx, id, search)
	if err != nil {
		return nil, err
	}
	for i := range issues {
		issues[i].TargetID = targetID
		issues[i].ProjectID = id
		issues[i] = p.stamp(issues[i])
	}
	return issues, nil
}
