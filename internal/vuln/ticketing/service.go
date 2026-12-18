package ticketing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

// Creator is the one place that turns a finding into a GitLab issue.
//
// It exists so the handler has no branching about duplicates, recoveries or partial
// failures, and so that behaviour is testable against a fake GitLab without HTTP.
type Creator struct {
	Store  *Store
	Client *Client
	// Provider/TargetID/IntegrationID are the vendor-neutral path. Client and
	// ProjectID remain as a GitLab compatibility shim for existing callers.
	Provider      Provider
	TargetID      string
	IntegrationID string
	ProjectID     int
	ProjectPath   string
	// Labels are the operator's configured defaults; severity labels are derived.
	Labels    []string
	CreatedBy string
	// AssigneeID is a resolved GitLab user id (0 = nobody). The username is kept for the
	// record, because ids are meaningless to a human reading the ticket row.
	AssigneeID   int
	AssigneeName string
	// RemediationStatus is the plan's verdict at filing time, stored for traceability.
	RemediationStatus string
	Log               *slog.Logger

	// inflight serialises creations for the same (finding, project) inside this process.
	// The unique index in the store stops two rows; this stops two issues. A deployment
	// with several server replicas would need a shared lock instead.
	mu       sync.Mutex
	inflight map[string]*sync.Mutex
}

// lockFor takes the per-finding lock and returns its release function.
func (c *Creator) lockFor(key string) func() {
	c.mu.Lock()
	if c.inflight == nil {
		c.inflight = map[string]*sync.Mutex{}
	}
	m, ok := c.inflight[key]
	if !ok {
		m = &sync.Mutex{}
		c.inflight[key] = m
	}
	c.mu.Unlock()
	m.Lock()
	return func() {
		m.Unlock()
		c.mu.Lock()
		if cur, ok := c.inflight[key]; ok && cur == m {
			delete(c.inflight, key)
		}
		c.mu.Unlock()
	}
}

func (c *Creator) resolvedProvider() (Provider, string, string, error) {
	if c.Provider != nil {
		target := strings.TrimSpace(c.TargetID)
		if target == "" && c.ProjectID > 0 {
			target = targetIDForProject(c.ProjectID)
		}
		integration := strings.TrimSpace(c.IntegrationID)
		if integration == "" {
			integration = c.Provider.Name()
		}
		return c.Provider, target, integration, nil
	}
	if c.Client != nil {
		integration := strings.TrimSpace(c.IntegrationID)
		if integration == "" {
			integration = ProviderGitLab
		}
		return NewGitLabProvider(c.Client), targetIDForProject(c.ProjectID), integration, nil
	}
	return nil, "", "", ErrNotConfigured
}

// CreateResult reports what happened, including whether an existing ticket was reused.
type CreateResult struct {
	Ticket Ticket `json:"ticket"`
	// Reused means GitLab was not asked to create anything: either the ticket was
	// already tracked, or a retry found the issue a previous attempt had created.
	Reused  bool   `json:"reused"`
	Created bool   `json:"created"`
	Message string `json:"message"`
}

// Create opens an issue for the finding, or returns the one that already exists.
//
// The order is deliberate: reserve the (finding, project) pair first, then look for a
// recovery candidate, then create. Every path that could create twice is covered:
//
//   - the reservation's unique index stops two concurrent requests;
//   - a pending reservation from an earlier ambiguous attempt triggers a marker search,
//     so an issue GitLab already created is adopted instead of duplicated;
//   - a definite failure removes the reservation, so a correction can be retried.
func (c *Creator) Create(ctx context.Context, f Finding, input IssueInput) (CreateResult, error) {
	if c.Store == nil {
		return CreateResult{}, ErrNotConfigured
	}
	provider, target, integration, err := c.resolvedProvider()
	if err != nil {
		return CreateResult{}, err
	}
	if strings.TrimSpace(target) == "" {
		return CreateResult{}, ErrNotConfigured
	}
	if strings.TrimSpace(f.FindingKey) == "" {
		return CreateResult{}, errors.New("a finding key is required: it is what prevents duplicate tickets")
	}
	if strings.TrimSpace(input.Title) == "" {
		input.Title = Title(f)
	}
	if strings.TrimSpace(input.Description) == "" {
		input.Description = RenderDescription(f)
	}
	unlock := c.lockFor(fmt.Sprintf("%s/%s/%s", f.FindingKey, integration, target))
	defer unlock()

	reserved, fresh, err := c.Store.Reserve(ctx, Ticket{
		FindingKey:        f.FindingKey,
		Asset:             f.Asset,
		VulnerabilityID:   f.VulnerabilityID,
		Provider:          provider.Name(),
		IntegrationID:     integration,
		TargetID:          target,
		ProjectID:         c.ProjectID,
		ProjectPath:       c.ProjectPath,
		Title:             input.Title,
		Labels:            input.Labels,
		Assignee:          c.AssigneeName,
		CreatedBy:         c.CreatedBy,
		RemediationStatus: c.RemediationStatus,
	})
	if err != nil {
		return CreateResult{}, err
	}
	if !fresh {
		if reserved.IssueIID > 0 {
			return CreateResult{Ticket: reserved, Reused: true,
				Message: fmt.Sprintf("Issue #%d already exists for this finding", reserved.IssueIID)}, nil
		}
		// A pending row: something was attempted and we do not know how it ended.
		// Look for the marker before creating a second issue.
		adopted, found, err := c.recover(ctx, reserved)
		if err != nil {
			return CreateResult{}, err
		}
		if found {
			return CreateResult{Ticket: adopted, Reused: true,
				Message: fmt.Sprintf("Recovered issue #%d from an earlier attempt", adopted.IssueIID)}, nil
		}
	}

	if c.AssigneeID > 0 && len(input.AssigneeIDs) == 0 {
		input.AssigneeIDs = []int{c.AssigneeID}
	}
	if strings.TrimSpace(c.AssigneeName) != "" && len(input.AssigneeNames) == 0 {
		input.AssigneeNames = []string{strings.TrimPrefix(c.AssigneeName, "@")}
	}
	issue, err := provider.CreateIssue(ctx, target, input)
	if err != nil {
		c.handleCreateError(ctx, reserved, err)
		return CreateResult{}, err
	}
	if issue.IID == 0 || issue.WebURL == "" {
		c.note(ctx, reserved.ID, "the ticketing provider accepted the request but returned no issue reference; check the tracker before retrying")
		return CreateResult{}, errors.New("the ticketing provider did not return an issue reference, so the ticket could not be recorded")
	}
	ticket, err := c.Store.Complete(ctx, reserved.ID, issue, c.ProjectPath, c.AssigneeName)
	if err != nil {
		// The issue exists; failing to store it is serious but must not read as "nothing
		// happened". The live URL is in the message so the operator can act.
		c.logf("ticket created but not recorded", "issue", issue.WebURL, "err", err)
		return CreateResult{}, fmt.Errorf("issue %s was created but could not be recorded: %w", issue.WebURL, err)
	}
	if c.Log != nil {
		c.Log.Info("ticketing issue created", "provider", provider.Name(), "ticket", ticket.ID,
			"target", target, "issue_number", ticket.ExternalNumber,
			"asset", ticket.Asset, "vulnerability", ticket.VulnerabilityID, "by", c.CreatedBy)
	}
	return CreateResult{Ticket: ticket, Created: true,
		Message: fmt.Sprintf("Created issue #%d in %s", firstNonEmptyInt(ticket.ExternalNumber, ticket.IssueIID), firstNonEmpty(ticket.ProjectPath, target))}, nil
}

// recover searches the destination project for an issue carrying this finding's marker.
func (c *Creator) recover(ctx context.Context, t Ticket) (Ticket, bool, error) {
	provider, target, _, err := c.resolvedProvider()
	if err != nil {
		return Ticket{}, false, err
	}
	if strings.TrimSpace(t.TargetID) != "" {
		target = t.TargetID
	}
	issues, err := provider.SearchIssues(ctx, target, MarkerSearch(t.FindingKey))
	if err != nil {
		// A failed search is not a reason to create a duplicate: report it and stop.
		return Ticket{}, false, fmt.Errorf("%w (a previous attempt may already have created an issue; "+
			"the search that would prove it also failed)", err)
	}
	for _, issue := range issues {
		if !strings.Contains(issue.Description, Marker(t.FindingKey)) {
			continue
		}
		updated, err := c.Store.Complete(ctx, t.ID, issue, c.ProjectPath, "")
		if err != nil {
			return Ticket{}, false, err
		}
		c.logf("adopted existing ticket", "ticket", updated.ID, "issue", firstNonEmptyInt(updated.ExternalNumber, updated.IssueIID))
		return updated, true, nil
	}
	return Ticket{}, false, nil
}

// handleCreateError separates "definitely not created" from "unknown".
//
// The distinction decides whether a retry is safe. A rejected token, a forbidden request
// or a validation error means nothing was created, so the reservation is released. A
// timeout, a dropped connection or a 5xx means an issue may exist, so the reservation is
// kept and the next attempt searches for it first.
func (c *Creator) handleCreateError(ctx context.Context, t Ticket, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrForbidden),
		errors.Is(err, ErrProjectMissing), errors.Is(err, ErrNoIssuePerms):
		if abandonErr := c.Store.Abandon(ctx, t.ID); abandonErr != nil {
			c.logf("could not release ticket reservation", "ticket", t.ID, "err", abandonErr)
		}
	case isAmbiguous(err):
		c.note(ctx, t.ID, "the ticketing provider did not confirm the issue; a retry will search for it before creating another")
	default:
		// A 4xx from GitLab is a decided answer: nothing was created.
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 {
			if abandonErr := c.Store.Abandon(ctx, t.ID); abandonErr != nil {
				c.logf("could not release ticket reservation", "ticket", t.ID, "err", abandonErr)
			}
			return
		}
		c.note(ctx, t.ID, "GitLab did not confirm the issue; a retry will search for it before creating another")
	}
}

// isAmbiguous reports whether a creation attempt could have succeeded server-side.
func isAmbiguous(err error) bool {
	if errors.Is(err, ErrUnreachable) {
		return true
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Status >= 500
	}
	return false
}

func (c *Creator) note(ctx context.Context, id, msg string) {
	if err := c.Store.MarkUnknown(ctx, id, msg); err != nil {
		c.logf("could not record ticket note", "ticket", id, "err", err)
	}
}

func (c *Creator) logf(msg string, args ...any) {
	if c.Log != nil {
		c.Log.Warn(msg, args...)
	}
}

// RefreshTicket reads the issue from GitLab and stores what it found.
func (c *Creator) RefreshTicket(ctx context.Context, id string) (Ticket, error) {
	t, err := c.Store.Get(ctx, id)
	if err != nil {
		return Ticket{}, err
	}
	provider, target, _, err := c.resolvedProvider()
	if err != nil {
		return t, err
	}
	if strings.TrimSpace(t.TargetID) != "" {
		target = t.TargetID
	}
	number := t.ExternalNumber
	if number == 0 {
		number = t.IssueIID
	}
	if number == 0 {
		return t, errors.New("this ticket has no issue yet: creation never completed")
	}
	issue, err := provider.GetIssue(ctx, target, number)
	if err != nil {
		_ = c.Store.MarkSyncError(ctx, id, err.Error())
		return t, err
	}
	raw := firstNonEmpty(issue.ProviderState, issue.State)
	updated, err := c.Store.UpdateProviderState(ctx, id, NormalizeState(issue.State), raw, issue.AssigneeName())
	if err != nil {
		return t, err
	}
	if c.Log != nil {
		c.Log.Info("ticketing issue state refreshed", "provider", provider.Name(), "ticket", id,
			"state", updated.State, "issue_number", updated.ExternalNumber)
	}
	return updated, nil
}

func firstNonEmptyInt(values ...int) int {
	for _, v := range values {
		if v != 0 {
			return v
		}
	}
	return 0
}

// CloseTicket closes the external issue and records the new normalized state.
func (c *Creator) CloseTicket(ctx context.Context, id string) (Ticket, error) {
	return c.changeTicketState(ctx, id, true)
}

// ReopenTicket reopens the external issue and records the new normalized state.
func (c *Creator) ReopenTicket(ctx context.Context, id string) (Ticket, error) {
	return c.changeTicketState(ctx, id, false)
}

func (c *Creator) changeTicketState(ctx context.Context, id string, close bool) (Ticket, error) {
	t, err := c.Store.Get(ctx, id)
	if err != nil {
		return Ticket{}, err
	}
	provider, target, _, err := c.resolvedProvider()
	if err != nil {
		return t, err
	}
	if strings.TrimSpace(t.TargetID) != "" {
		target = t.TargetID
	}
	number := firstNonEmptyInt(t.ExternalNumber, t.IssueIID)
	if number == 0 {
		return t, errors.New("this ticket has no issue yet: creation never completed")
	}
	var issue Issue
	if close {
		issue, err = provider.CloseIssue(ctx, target, number)
	} else {
		issue, err = provider.ReopenIssue(ctx, target, number)
	}
	if err != nil {
		_ = c.Store.MarkSyncError(ctx, id, err.Error())
		return t, err
	}
	raw := firstNonEmpty(issue.ProviderState, issue.State)
	return c.Store.UpdateProviderState(ctx, id, NormalizeState(issue.State), raw, issue.AssigneeName())
}

// AddComment posts a comment on the external issue and clears sync_error.
func (c *Creator) AddComment(ctx context.Context, id, body string) error {
	t, err := c.Store.Get(ctx, id)
	if err != nil {
		return err
	}
	provider, target, _, err := c.resolvedProvider()
	if err != nil {
		return err
	}
	if strings.TrimSpace(t.TargetID) != "" {
		target = t.TargetID
	}
	number := firstNonEmptyInt(t.ExternalNumber, t.IssueIID)
	if number == 0 {
		return errors.New("this ticket has no issue yet: creation never completed")
	}
	if err := provider.AddComment(ctx, target, number, body); err != nil {
		_ = c.Store.MarkSyncError(ctx, id, err.Error())
		return err
	}
	return nil
}

// LinkTicket associates an existing provider issue with a finding. It never
// creates an issue; it fetches the issue first so a typo cannot record a dead link.
func (c *Creator) LinkTicket(ctx context.Context, f Finding, number int, projectPath string) (CreateResult, error) {
	if c.Store == nil {
		return CreateResult{}, ErrNotConfigured
	}
	provider, target, integration, err := c.resolvedProvider()
	if err != nil {
		return CreateResult{}, err
	}
	if strings.TrimSpace(target) == "" {
		return CreateResult{}, ErrNotConfigured
	}
	if number <= 0 {
		return CreateResult{}, errors.New("an existing ticket number is required")
	}
	if strings.TrimSpace(f.FindingKey) == "" {
		return CreateResult{}, errors.New("a finding key is required: it is what prevents duplicate tickets")
	}
	unlock := c.lockFor(fmt.Sprintf("link/%s/%s/%s", f.FindingKey, integration, target))
	defer unlock()
	reserved, fresh, err := c.Store.Reserve(ctx, Ticket{
		FindingKey: f.FindingKey, Asset: f.Asset, VulnerabilityID: f.VulnerabilityID,
		Provider: provider.Name(), IntegrationID: integration, TargetID: target,
		ProjectID: c.ProjectID, ProjectPath: projectPath,
		Title: Title(f), Labels: "", Assignee: c.AssigneeName,
		CreatedBy: c.CreatedBy, RemediationStatus: c.RemediationStatus,
	})
	if err != nil {
		return CreateResult{}, err
	}
	if !fresh && firstNonEmptyInt(reserved.ExternalNumber, reserved.IssueIID) > 0 {
		return CreateResult{Ticket: reserved, Reused: true,
			Message: fmt.Sprintf("Finding is already linked to issue #%d", firstNonEmptyInt(reserved.ExternalNumber, reserved.IssueIID))}, nil
	}
	issue, err := provider.GetIssue(ctx, target, number)
	if err != nil {
		if fresh {
			_ = c.Store.Abandon(ctx, reserved.ID)
		}
		return CreateResult{}, err
	}
	if issue.WebURL == "" {
		if fresh {
			_ = c.Store.Abandon(ctx, reserved.ID)
		}
		return CreateResult{}, errors.New("the ticketing provider returned no issue URL for that number")
	}
	ticket, err := c.Store.Complete(ctx, reserved.ID, issue, projectPath, c.AssigneeName)
	if err != nil {
		return CreateResult{}, err
	}
	return CreateResult{Ticket: ticket, Reused: false,
		Message: fmt.Sprintf("Linked existing issue #%d", firstNonEmptyInt(ticket.ExternalNumber, ticket.IssueIID))}, nil
}
