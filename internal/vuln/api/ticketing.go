package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/ticketing"
)

// Vendor-neutral ticketing API. GitLab endpoints remain as compatibility routes;
// the /api/integrations/ticketing/{provider} family serves every provider through
// the shared Provider/Creator path.

func (s *Server) ticketingProvider(w http.ResponseWriter, r *http.Request) (string, bool) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if provider != ticketing.ProviderGitLab && provider != ticketing.ProviderGitHub {
		writeError(w, http.StatusNotFound, "provider_not_found", "unsupported ticketing provider")
		return "", false
	}
	return provider, true
}

func (s *Server) githubPath() string {
	if p := strings.TrimSpace(s.opts.GitHubPath); p != "" {
		return p
	}
	return ticketing.DefaultGitHubConfigPath()
}

func (s *Server) githubSettings() (ticketing.GitHubSettings, error) {
	path := s.githubPath()
	file, err := ticketing.LoadGitHub(path)
	if err != nil {
		return ticketing.GitHubSettings{}, fmt.Errorf("%w (the server must be able to read %s; "+
			"if the server was ever started as root, run `chown <server user> %s` and `chmod 600 %s`)",
			err, path, path, path)
	}
	return ticketing.WithGitHubEnv(file, s.getenv), nil
}

func (s *Server) githubClient(settings ticketing.GitHubSettings) (*ticketing.GitHubClient, error) {
	if !settings.Enabled {
		return nil, fmt.Errorf("%w: ticketing is disabled", ticketing.ErrNotConfigured)
	}
	if settings.Token == "" {
		return nil, fmt.Errorf("%w: no GitHub access token is set", ticketing.ErrNotConfigured)
	}
	return ticketing.NewGitHubClient(settings.ClientConfig(), s.log)
}

func (s *Server) githubTokenSource() string {
	if ticketing.GitHubTokenFromEnv(s.getenv) {
		return "environment"
	}
	return "file"
}

func (s *Server) githubView(settings ticketing.GitHubSettings) map[string]any {
	ready := settings.Usable()
	reason := ""
	switch {
	case !settings.Enabled:
		reason = "GitHub ticketing is disabled."
	case settings.Token == "":
		reason = "No GitHub access token is configured."
	case strings.TrimSpace(settings.Repository) == "":
		reason = "No destination repository is selected."
	}
	return map[string]any{
		"provider":            ticketing.ProviderGitHub,
		"enabled":             settings.Enabled,
		"url":                 settings.ClientConfig().BaseURL,
		"repository":          settings.Repository,
		"labels":              settings.Labels,
		"assignee":            settings.Assignee,
		"timeout_seconds":     int(settings.Timeout().Seconds()),
		"allow_insecure_http": settings.AllowInsecureHTTP,
		"token_set":           settings.Token != "",
		"token_source":        s.githubTokenSource(),
		"ready":               ready,
		"blocked":             reason,
		"verified_at":         settings.VerifiedAt,
		"verify_ok":           settings.VerifyOK,
		"verify_note":         settings.VerifyDetail,
		"config_file":         s.githubPath(),
	}
}

func (s *Server) handleTicketingProviders(w http.ResponseWriter, r *http.Request) {
	gl, _ := s.gitlabSettings()
	gh, _ := s.githubSettings()
	glProvider := &ticketing.ProviderInfo{ID: ticketing.ProviderGitLab, Name: "GitLab",
		Capabilities: ticketing.NewGitLabProvider(nil).Capabilities(), Ready: gl.Usable(), Blocked: gitlabBlockedReason(gl)}
	ghProvider := &ticketing.ProviderInfo{ID: ticketing.ProviderGitHub, Name: "GitHub Issues",
		Capabilities: (&ticketing.GitHubClient{}).Capabilities(), Ready: gh.Usable(), Blocked: githubBlockedReason(gh)}
	writeJSON(w, http.StatusOK, map[string]any{"items": []*ticketing.ProviderInfo{glProvider, ghProvider}, "total": 2})
}

func gitlabBlockedReason(s ticketing.Settings) string {
	switch {
	case !s.Enabled:
		return "GitLab ticketing is disabled."
	case strings.TrimSpace(s.URL) == "":
		return "No GitLab server URL is configured."
	case s.Token == "":
		return "No access token is configured."
	case s.ProjectID <= 0:
		return "No destination project is selected."
	}
	return ""
}

func githubBlockedReason(s ticketing.GitHubSettings) string {
	switch {
	case !s.Enabled:
		return "GitHub ticketing is disabled."
	case s.Token == "":
		return "No GitHub access token is configured."
	case strings.TrimSpace(s.Repository) == "":
		return "No destination repository is selected."
	}
	return ""
}

func (s *Server) handleTicketingGet(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabGet(w, r)
		return
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.githubView(settings))
}

func (s *Server) handleTicketingPut(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabPut(w, r)
		return
	}
	var body struct {
		Enabled           *bool     `json:"enabled"`
		URL               *string   `json:"url"`
		Token             *string   `json:"token"`
		ClearToken        bool      `json:"clear_token"`
		Repository        *string   `json:"repository"`
		Labels            *[]string `json:"labels"`
		Assignee          *string   `json:"assignee"`
		TimeoutSeconds    *int      `json:"timeout_seconds"`
		AllowInsecureHTTP *bool     `json:"allow_insecure_http"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	if body.AllowInsecureHTTP != nil {
		settings.AllowInsecureHTTP = *body.AllowInsecureHTTP
	}
	if body.URL != nil {
		settings.URL = strings.TrimSpace(*body.URL)
	}
	if settings.URL != "" {
		if _, err := ticketing.ValidateGitHubBaseURL(settings.URL, settings.AllowInsecureHTTP); err != nil {
			writeError(w, http.StatusBadRequest, "github_url_rejected", err.Error())
			return
		}
	}
	if body.Token != nil {
		if token := strings.TrimSpace(*body.Token); token != "" {
			settings.Token = token
		}
	}
	if body.ClearToken {
		settings.Token = ""
	}
	if body.Repository != nil {
		settings.Repository = strings.TrimSpace(*body.Repository)
	}
	if settings.Repository != "" && !strings.Contains(settings.Repository, "/") {
		writeError(w, http.StatusBadRequest, "invalid_request", "repository must be owner/repo")
		return
	}
	if body.Labels != nil {
		settings.Labels = cleanLabels(*body.Labels)
	}
	if body.Assignee != nil {
		settings.Assignee = strings.TrimSpace(strings.TrimPrefix(*body.Assignee, "@"))
	}
	if body.TimeoutSeconds != nil {
		if *body.TimeoutSeconds < 1 || *body.TimeoutSeconds > 60 {
			writeError(w, http.StatusBadRequest, "invalid_request", "timeout must be between 1 and 60 seconds")
			return
		}
		settings.TimeoutSeconds = *body.TimeoutSeconds
	}
	if body.Enabled != nil {
		settings.Enabled = *body.Enabled
	}
	if body.URL != nil || body.Token != nil || body.Repository != nil || body.AllowInsecureHTTP != nil || body.ClearToken {
		settings.VerifiedAt = nil
		settings.VerifyOK = false
		settings.VerifyDetail = ""
	}
	if err := ticketing.SaveGitHub(s.githubPath(), settings); err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error",
			"could not save the GitHub configuration: "+err.Error())
		return
	}
	s.audit(r, "github.config", settings.ClientConfig().BaseURL,
		fmt.Sprintf("enabled=%t repository=%s token_set=%t", settings.Enabled, settings.Repository, settings.Token != ""))
	s.log.Info("github configuration updated", "enabled", settings.Enabled, "url", settings.ClientConfig().BaseURL,
		"repository", settings.Repository, "token_set", settings.Token != "", "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, s.githubView(settings))
}

func (s *Server) handleTicketingTest(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabTest(w, r)
		return
	}
	s.handleGitHubTest(w, r)
}

func (s *Server) handleGitHubTest(w http.ResponseWriter, r *http.Request) {
	var over struct {
		URL               *string `json:"url"`
		Token             *string `json:"token"`
		Repository        *string `json:"repository"`
		AllowInsecureHTTP *bool   `json:"allow_insecure_http"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&over)
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	if over.URL != nil && strings.TrimSpace(*over.URL) != "" {
		settings.URL = strings.TrimSpace(*over.URL)
	}
	if over.Token != nil && strings.TrimSpace(*over.Token) != "" {
		settings.Token = strings.TrimSpace(*over.Token)
	}
	if over.Repository != nil {
		settings.Repository = strings.TrimSpace(*over.Repository)
	}
	if over.AllowInsecureHTTP != nil {
		settings.AllowInsecureHTTP = *over.AllowInsecureHTTP
	}
	settings.Enabled = true
	client, err := s.githubClient(settings)
	if err != nil {
		writeJSON(w, http.StatusOK, ticketing.VerifyResult{
			OK:      false,
			Checks:  []ticketing.Check{{Name: "Configuration is complete", OK: false, Detail: err.Error()}},
			Summary: "The configuration is incomplete: " + strings.TrimPrefix(err.Error(), ticketing.ErrNotConfigured.Error()+": "),
		})
		return
	}
	res := client.Verify(r.Context(), settings.Repository)
	saved, _ := ticketing.LoadGitHub(s.githubPath())
	saved = ticketing.WithGitHubEnv(saved, s.getenv)
	now := s.opts.Now().UTC()
	if saved.ClientConfig().BaseURL == settings.ClientConfig().BaseURL &&
		saved.Repository == settings.Repository && saved.Token == settings.Token {
		saved.VerifiedAt = &now
		saved.VerifyOK = res.OK
		saved.VerifyDetail = res.Summary
		if err := ticketing.SaveGitHub(s.githubPath(), saved); err != nil {
			s.log.Warn("could not record GitHub verification", "err", err)
		}
	}
	s.log.Info("github connection test", "ok", res.OK, "user", res.User,
		"can_create_issues", res.CanCreateIssues, "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTicketingProjects(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabProjects(w, r)
		return
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	client, err := s.githubClient(settings)
	if err != nil {
		writeError(w, http.StatusConflict, "github_not_configured", err.Error())
		return
	}
	items, err := client.Projects(r.Context(), r.URL.Query().Get("search"), 50)
	if err != nil {
		writeError(w, gitlabStatus(err), "github_error", humanTicketingError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) handleTicketingUsers(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabUsers(w, r)
		return
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	client, err := s.githubClient(settings)
	if err != nil {
		writeError(w, http.StatusConflict, "github_not_configured", err.Error())
		return
	}
	users, err := client.SearchUsers(r.Context(), r.URL.Query().Get("search"))
	if err != nil {
		writeError(w, gitlabStatus(err), "github_error", humanTicketingError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users, "total": len(users)})
}

func (s *Server) ticketingFindingForRequest(w http.ResponseWriter, r *http.Request) (ticketing.Finding, *vulnRow, bool) {
	var body struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return ticketing.Finding{}, nil, false
	}
	f, row, err := s.ticketingFindingFromID(r.Context(), body.FindingID)
	if err != nil {
		if errors.Is(err, errFindingNotFound) {
			writeError(w, http.StatusNotFound, "finding_not_found", "no finding with that identifier in the stored assessments")
		} else {
			s.writeDatasetError(w, err)
		}
		return ticketing.Finding{}, nil, false
	}
	return f, row, true
}

var errFindingNotFound = errors.New("finding not found")

func (s *Server) ticketingFindingFromID(ctx context.Context, id string) (ticketing.Finding, *vulnRow, error) {
	ds, err := s.buildDataset(ctx)
	if err != nil {
		return ticketing.Finding{}, nil, err
	}
	row, ok := ds.ByID[strings.TrimSpace(id)]
	if !ok {
		return ticketing.Finding{}, nil, errFindingNotFound
	}
	var host assetInfo
	var fallback string
	if hv, ok := ds.Hosts[row.Asset]; ok {
		host, fallback = hv.Asset, hv.Host
	}
	var item *remediate.Item
	if s.remediate != nil {
		if it, err := s.remediate.FindForFinding(ctx, row.Asset, row.CVE, row.Product, row.InstalledVersion); err == nil {
			item = it
		}
	}
	return s.gitlabFinding(host, fallback, row, item), row, nil
}

func (s *Server) handleTicketingPreview(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabPreview(w, r)
		return
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	f, _, ok := s.ticketingFindingForRequest(w, r)
	if !ok {
		return
	}
	labels := ticketing.Labels(settings.Labels, f)
	plan, description := ticketing.Compose(f)
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":    ticketing.ProviderGitHub,
		"title":       ticketing.Title(f),
		"description": description,
		"plan":        plan,
		"labels":      labels,
		"label_field": ticketing.LabelString(labels),
		"repository":  settings.Repository,
		"target_id":   settings.Repository,
		"project_id":  0,
		"finding_key": f.FindingKey,
	})
}

func (s *Server) handleTicketingTickets(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if s.tickets == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []ticketing.Ticket{}, "total": 0})
		return
	}
	key := strings.TrimSpace(r.URL.Query().Get("finding_key"))
	var (
		items []ticketing.Ticket
		err   error
	)
	if key != "" {
		items, err = s.tickets.ForFindingProvider(r.Context(), key, provider)
	} else {
		items, err = s.tickets.ListByProvider(r.Context(), provider, 50)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ticket_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) handleTicketingCreateTicket(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabCreateTicket(w, r)
		return
	}
	s.handleGitHubCreateTicket(w, r)
}

func (s *Server) handleGitHubCreateTicket(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FindingID   string   `json:"finding_id"`
		Repository  string   `json:"repository"`
		TargetID    string   `json:"target_id"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Labels      []string `json:"labels"`
		Assignee    string   `json:"assignee"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	settings, err := s.githubSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
		return
	}
	if !settings.Usable() {
		writeError(w, http.StatusConflict, "github_not_configured",
			"GitHub ticketing is not ready: enable it in Settings → Integrations → Ticketing and set a token and repository")
		return
	}
	client, err := s.githubClient(settings)
	if err != nil {
		writeError(w, http.StatusConflict, "github_not_configured", err.Error())
		return
	}
	target := strings.TrimSpace(firstNonEmptyString(body.Repository, body.TargetID, settings.Repository))
	project, err := client.Project(r.Context(), target)
	if err != nil {
		writeError(w, gitlabStatus(err), "github_error", humanTicketingError(err))
		return
	}
	// Build finding content from the finding_id; title/description overrides from
	// the preview composer are applied below.
	f, _, ferr := s.ticketingFindingFromID(r.Context(), body.FindingID)
	if ferr != nil {
		if errors.Is(ferr, errFindingNotFound) {
			writeError(w, http.StatusNotFound, "finding_not_found", "no finding with that identifier in the stored assessments")
		} else {
			s.writeDatasetError(w, ferr)
		}
		return
	}
	labels := ticketing.Labels(settings.Labels, f)
	if len(body.Labels) > 0 {
		labels = ticketing.Labels(append(settings.Labels, body.Labels...), f)
	}
	input := ticketing.IssueInput{Title: strings.TrimSpace(body.Title), Description: body.Description, Labels: ticketing.LabelString(labels)}
	if input.Title == "" {
		input.Title = ticketing.Title(f)
	}
	if strings.TrimSpace(input.Description) == "" {
		input.Description = ticketing.RenderDescription(f)
	}
	creator := &ticketing.Creator{
		Store: s.tickets, Provider: client, TargetID: target,
		IntegrationID: ticketing.ProviderGitHub, ProjectID: project.ID,
		ProjectPath: project.PathWithNamespace, Labels: settings.Labels,
		CreatedBy: s.actorName(r), Log: s.log,
	}
	assigneeQuery := strings.TrimSpace(firstNonEmptyString(body.Assignee, settings.Assignee))
	if assigneeQuery != "" {
		user, err := client.FindUser(r.Context(), assigneeQuery)
		if err != nil {
			writeError(w, http.StatusBadRequest, "github_assignee_unknown",
				"the default assignee is not a GitHub account this token can see: "+err.Error())
			return
		}
		creator.AssigneeID, creator.AssigneeName = user.ID, user.Username
	}
	res, err := creator.Create(r.Context(), f, input)
	if err != nil {
		writeError(w, gitlabStatus(err), "github_error", humanTicketingError(err))
		return
	}
	s.audit(r, "ticket.create", res.Ticket.ID,
		fmt.Sprintf("provider=github issue=#%d created=%t reused=%t asset=%s vuln=%s",
			firstNonEmptyInt(res.Ticket.ExternalNumber, res.Ticket.IssueIID), res.Created, res.Reused, f.Asset, f.VulnerabilityID))
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket": res.Ticket, "created": res.Created, "reused": res.Reused, "message": res.Message,
	})
}

// handleTicketingCreateGroupTicket files one issue for a remediation unit
// (upgrade/KB) using the configured provider, GitHub Included.
func (s *Server) handleTicketingCreateGroupTicket(w http.ResponseWriter, r *http.Request) {
	providerName, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	var body struct {
		Asset   string   `json:"asset"`
		Product string   `json:"product"`
		Fixed   string   `json:"fixed_version"`
		ItemIDs []string `json:"item_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if strings.TrimSpace(body.Asset) == "" || (strings.TrimSpace(body.Fixed) == "" && len(body.ItemIDs) == 0) {
		writeError(w, http.StatusBadRequest, "invalid_request", "asset and fixed_version or item_ids are required")
		return
	}
	items, err := s.remediationItemsForGroup(r.Context(), body.Asset, body.Product, body.Fixed, body.ItemIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "remediation_error", err.Error())
		return
	}
	if len(items) == 0 {
		writeError(w, http.StatusConflict, "nothing_to_close", "no open findings are closed by that action on this asset")
		return
	}
	fixed := strings.TrimSpace(body.Fixed)
	if fixed == "" {
		fixed = items[0].FixedVersion
	}
	if fixed == "" {
		writeError(w, http.StatusConflict, "needs_fixed_version", "the selected findings have no fixed version to ticket")
		return
	}
	group := ticketing.Group{
		Asset: body.Asset, Product: body.Product, Fixed: fixed,
		Action: fixed, Kind: "package_upgrade",
	}
	if strings.HasPrefix(strings.ToUpper(fixed), "KB") {
		group.Kind = "windows_update"
	}
	ds, dsErr := s.buildDataset(r.Context())
	kevByVuln := map[string]bool{}
	if dsErr == nil {
		for _, row := range ds.Vulns {
			if row.KEV {
				kevByVuln[strings.ToLower(row.Asset)+"|"+strings.ToUpper(row.CVE)] = true
			}
		}
	}
	var reboot bool
	for _, it := range items {
		group.Findings = append(group.Findings, ticketing.Finding{
			VulnerabilityID: it.VulnerabilityID, Severity: it.Severity, EffectiveSeverity: it.Severity,
			Asset: it.Asset, Product: it.Product, FixedVersion: it.FixedVersion,
			KEV: kevByVuln[strings.ToLower(it.Asset)+"|"+strings.ToUpper(it.VulnerabilityID)],
		})
		if strings.Contains(strings.ToLower(it.Remediation), "restart is required") {
			reboot = true
		}
		if group.Installed == "" && it.InstalledVersion != "" {
			group.Installed = it.InstalledVersion
		}
	}
	group.Reboot = reboot
	if own, oerr := s.remediate.Ownership(body.Asset); oerr == nil {
		group.Access = ticketing.AccessBlock{Host: body.Asset, SSHUser: own.SSHUser, SSHHost: own.SSHHost,
			SSHJump: own.SSHJump, SSHPort: own.SSHPort, Runbook: own.RunbookURL}
	}
	if dsErr == nil {
		if hv, ok := ds.Hosts[body.Asset]; ok {
			group.Hostname = firstNonEmptyString(hv.Asset.Hostname, body.Asset)
			group.OS, group.OSVersion = hv.Asset.OS, hv.Asset.OSVersion
		}
	}
	creator := &ticketing.Creator{Store: s.tickets, IntegrationID: providerName,
		CreatedBy: s.actorName(r), Log: s.log}
	errorCode := providerName + "_error"
	switch providerName {
	case ticketing.ProviderGitLab:
		settings, err := s.gitlabSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "gitlab_config_error", err.Error())
			return
		}
		if !settings.Usable() {
			writeError(w, http.StatusConflict, "gitlab_not_configured",
				"GitLab ticketing is not ready: enable it in Settings → Integrations → Ticketing and set a server, token and project")
			return
		}
		client, err := s.gitlabClient(settings)
		if err != nil {
			writeError(w, http.StatusConflict, "gitlab_not_configured", err.Error())
			return
		}
		project, err := client.Project(r.Context(), settings.ProjectID)
		if err != nil {
			writeError(w, gitlabStatus(err), errorCode, humanTicketingError(err))
			return
		}
		creator.Client = client
		creator.ProjectID = settings.ProjectID
		creator.ProjectPath = project.PathWithNamespace
		if settings.Assignee != "" {
			if user, uerr := client.FindUser(r.Context(), settings.Assignee); uerr == nil {
				creator.AssigneeID, creator.AssigneeName = user.ID, user.Username
			}
		}
	case ticketing.ProviderGitHub:
		settings, err := s.githubSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
			return
		}
		if !settings.Usable() {
			writeError(w, http.StatusConflict, "github_not_configured",
				"GitHub ticketing is not ready: enable it in Settings → Integrations → Ticketing and set a token and repository")
			return
		}
		client, err := s.githubClient(settings)
		if err != nil {
			writeError(w, http.StatusConflict, "github_not_configured", err.Error())
			return
		}
		target := strings.TrimSpace(settings.Repository)
		project, err := client.Project(r.Context(), target)
		if err != nil {
			writeError(w, gitlabStatus(err), errorCode, humanTicketingError(err))
			return
		}
		creator.Provider = client
		creator.TargetID = target
		creator.ProjectID = project.ID
		creator.ProjectPath = project.PathWithNamespace
		creator.AssigneeName = settings.Assignee
	}
	res, err := creator.CreateGroup(r.Context(), group)
	if err != nil {
		writeError(w, gitlabStatus(err), errorCode, humanTicketingError(err))
		return
	}
	s.audit(r, "ticket.group", firstNonEmpty(group.Action, group.Fixed),
		fmt.Sprintf("provider=%s asset=%s action=%s cves=%d issue=#%d created=%t",
			providerName, group.Asset, group.Action, len(group.Findings), firstNonEmptyInt(res.Ticket.ExternalNumber, res.Ticket.IssueIID), res.Created))
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket": res.Ticket, "created": res.Created, "reused": res.Reused,
		"message": res.Message, "cves": len(group.Findings),
	})
}

func (s *Server) handleTicketingTicketRefresh(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if provider == ticketing.ProviderGitLab {
		s.handleGitLabTicketRefresh(w, r)
		return
	}
	s.ticketingLifecycle(w, r, func(creator *ticketing.Creator, id string) (any, error) {
		t, err := creator.RefreshTicket(r.Context(), id)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ticket": t}, nil
	})
}

func (s *Server) handleTicketingTicketClose(w http.ResponseWriter, r *http.Request) {
	s.ticketingLifecycle(w, r, func(creator *ticketing.Creator, id string) (any, error) {
		t, err := creator.CloseTicket(r.Context(), id)
		if err != nil {
			return nil, err
		}
		s.audit(r, "ticket.close", id, "provider="+creator.Provider.Name())
		return map[string]any{"ticket": t}, nil
	})
}

func (s *Server) handleTicketingTicketReopen(w http.ResponseWriter, r *http.Request) {
	s.ticketingLifecycle(w, r, func(creator *ticketing.Creator, id string) (any, error) {
		t, err := creator.ReopenTicket(r.Context(), id)
		if err != nil {
			return nil, err
		}
		s.audit(r, "ticket.reopen", id, "provider="+creator.Provider.Name())
		return map[string]any{"ticket": t}, nil
	})
}

func (s *Server) handleTicketingTicketComment(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Body) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "a comment body is required")
		return
	}
	s.ticketingLifecycle(w, r, func(creator *ticketing.Creator, id string) (any, error) {
		if err := creator.AddComment(r.Context(), id, strings.TrimSpace(body.Body)); err != nil {
			return nil, err
		}
		s.audit(r, "ticket.comment", id, "provider="+creator.Provider.Name())
		return map[string]any{"ok": true}, nil
	})
}

func (s *Server) ticketingLifecycle(w http.ResponseWriter, r *http.Request, fn func(*ticketing.Creator, string) (any, error)) {
	providerName, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	if s.tickets == nil {
		writeError(w, http.StatusNotFound, "not_found", "no such ticket")
		return
	}
	id := r.PathValue("id")
	t, err := s.tickets.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, ticketing.ErrTicketNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no such ticket")
			return
		}
		writeError(w, http.StatusInternalServerError, "ticket_error", err.Error())
		return
	}
	if ticketProvider(t) != providerName {
		writeError(w, http.StatusNotFound, "not_found", "ticket belongs to a different provider")
		return
	}
	var provider ticketing.Provider
	var target string
	switch providerName {
	case ticketing.ProviderGitLab:
		settings, err := s.gitlabSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "gitlab_config_error", err.Error())
			return
		}
		client, err := s.gitlabClient(settings)
		if err != nil {
			writeError(w, http.StatusConflict, "gitlab_not_configured", err.Error())
			return
		}
		provider = ticketing.NewGitLabProvider(client)
		target = t.TargetID
		if target == "" && t.ProjectID > 0 {
			target = strconv.Itoa(t.ProjectID)
		}
	case ticketing.ProviderGitHub:
		settings, err := s.githubSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
			return
		}
		client, err := s.githubClient(settings)
		if err != nil {
			writeError(w, http.StatusConflict, "github_not_configured", err.Error())
			return
		}
		provider = client
		target = t.TargetID
		if target == "" {
			target = settings.Repository
		}
	}
	creator := &ticketing.Creator{Store: s.tickets, Provider: provider, TargetID: target,
		IntegrationID: providerName, ProjectID: t.ProjectID, ProjectPath: t.ProjectPath, Log: s.log}
	out, err := fn(creator, id)
	if err != nil {
		// Error code follows the selected provider; GitLab lifecycle failures
		// must not masquerade as github_error.
		writeError(w, gitlabStatus(err), providerName+"_error", humanTicketingError(err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func ticketProvider(t ticketing.Ticket) string {
	if strings.TrimSpace(t.Provider) == "" {
		return ticketing.ProviderGitLab
	}
	return t.Provider
}

func humanTicketingError(err error) string {
	switch {
	case errors.Is(err, ticketing.ErrRateLimited):
		return "The ticketing provider rate limit was reached. Retry later or check the provider's rate-limit window."
	case errors.Is(err, ticketing.ErrUnauthorized):
		return "The ticketing provider rejected the access token. Update it in Settings → Integrations → Ticketing."
	case errors.Is(err, ticketing.ErrForbidden):
		return "The access token is not allowed to create issues in that target. Check repository/project permissions."
	case errors.Is(err, ticketing.ErrProjectMissing):
		return "The destination project or repository was not found, or the token cannot see it."
	case errors.Is(err, ticketing.ErrUnreachable):
		return "The ticketing provider could not be reached from Clanker Guard. Check the API URL and connection."
	case errors.Is(err, ticketing.ErrInsecureURL):
		return err.Error()
	case errors.Is(err, ticketing.ErrNotConfigured):
		return strings.TrimPrefix(err.Error(), ticketing.ErrNotConfigured.Error()+": ")
	default:
		return err.Error()
	}
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstNonEmptyInt(vals ...int) int {
	for _, v := range vals {
		if v != 0 {
			return v
		}
	}
	return 0
}

// ensure model import is retained for future provider adapters needing finding identity.
var _ = model.Finding{}

// handleTicketingLinkTicket links an existing external issue to a finding
// without creating anything. A typo is rejected by fetching the issue first.
func (s *Server) handleTicketingLinkTicket(w http.ResponseWriter, r *http.Request) {
	providerName, ok := s.ticketingProvider(w, r)
	if !ok {
		return
	}
	var body struct {
		FindingID      string `json:"finding_id"`
		ExternalNumber int    `json:"external_number"`
		Repository     string `json:"repository"`
		TargetID       string `json:"target_id"`
		ProjectID      int    `json:"project_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	f, _, err := s.ticketingFindingFromID(r.Context(), body.FindingID)
	if err != nil {
		if errors.Is(err, errFindingNotFound) {
			writeError(w, http.StatusNotFound, "finding_not_found", "no finding with that identifier in the stored assessments")
		} else {
			s.writeDatasetError(w, err)
		}
		return
	}
	var (
		provider    ticketing.Provider
		target      string
		projectID   int
		projectPath string
	)
	switch providerName {
	case ticketing.ProviderGitLab:
		settings, err := s.gitlabSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "gitlab_config_error", err.Error())
			return
		}
		if !settings.Usable() {
			writeError(w, http.StatusConflict, "gitlab_not_configured", "GitLab ticketing is not ready")
			return
		}
		client, err := s.gitlabClient(settings)
		if err != nil {
			writeError(w, http.StatusConflict, "gitlab_not_configured", err.Error())
			return
		}
		pid := settings.ProjectID
		if body.ProjectID > 0 {
			pid = body.ProjectID
		}
		project, err := client.Project(r.Context(), pid)
		if err != nil {
			writeError(w, gitlabStatus(err), "ticketing_error", humanTicketingError(err))
			return
		}
		provider = ticketing.NewGitLabProvider(client)
		target = strconv.Itoa(pid)
		projectID, projectPath = pid, project.PathWithNamespace
	case ticketing.ProviderGitHub:
		settings, err := s.githubSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "github_config_error", err.Error())
			return
		}
		if !settings.Usable() {
			writeError(w, http.StatusConflict, "github_not_configured", "GitHub ticketing is not ready")
			return
		}
		client, err := s.githubClient(settings)
		if err != nil {
			writeError(w, http.StatusConflict, "github_not_configured", err.Error())
			return
		}
		target = strings.TrimSpace(firstNonEmptyString(body.Repository, body.TargetID, settings.Repository))
		project, err := client.Project(r.Context(), target)
		if err != nil {
			writeError(w, gitlabStatus(err), "github_error", humanTicketingError(err))
			return
		}
		provider = client
		projectID, projectPath = project.ID, project.PathWithNamespace
	}
	creator := &ticketing.Creator{Store: s.tickets, Provider: provider, TargetID: target,
		IntegrationID: providerName, ProjectID: projectID, ProjectPath: projectPath,
		CreatedBy: s.actorName(r), Log: s.log}
	res, err := creator.LinkTicket(r.Context(), f, body.ExternalNumber, projectPath)
	if err != nil {
		writeError(w, gitlabStatus(err), "ticketing_error", humanTicketingError(err))
		return
	}
	s.audit(r, "ticket.link", res.Ticket.ID,
		fmt.Sprintf("provider=%s issue=#%d", providerName, firstNonEmptyInt(res.Ticket.ExternalNumber, res.Ticket.IssueIID)))
	writeJSON(w, http.StatusOK, map[string]any{"ticket": res.Ticket, "reused": res.Reused, "message": res.Message})
}
