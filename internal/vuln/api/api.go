// Package api exposes Clanker Guard's assessment data over HTTP for the web UI.
//
// The API is a thin, read-mostly projection of data the scanner already
// produced: reports in the local SQLite store, feed freshness, and scan jobs.
// It never re-implements correlation or risk scoring — those stay in
// internal/vuln/assess so the UI and the CLI can never disagree.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/aihub"
	"github.com/bgdnvk/clanker/internal/secretbox"
	"github.com/bgdnvk/clanker/internal/vuln/auth"
	"github.com/bgdnvk/clanker/internal/vuln/automation"
	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/improve"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
	schema "github.com/bgdnvk/clanker/internal/vuln/schema"
	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
	"github.com/bgdnvk/clanker/internal/vuln/ticketing"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

// DefaultRetentionDays bounds raw historical assessment storage by default.
// Trend snapshots and remediation work items are separate and survive pruning.
const DefaultRetentionDays = 365

// Options configures the HTTP server.
type Options struct {
	// CachePath is the SQLite intelligence/history database.
	CachePath string
	// WebDir is the built frontend directory (empty disables static serving).
	WebDir string
	// ToolVersion is reported by /api/meta and shown in the UI footer.
	ToolVersion string
	// Token, when set, is required on every /api request (X-Guard-Token).
	Token string
	// AuthPath is the credential file for password sign-in. An empty path
	// disables password auth entirely (token-only or unauthenticated).
	AuthPath string
	// Auth overrides AuthPath (tests). When nil, AuthPath is loaded.
	Auth *auth.Store
	// SessionTTL is the absolute lifetime of a sign-in. Defaults to auth.DefaultSessionTTL.
	SessionTTL time.Duration
	// SessionIdleTTL ends a session after inactivity. Defaults to auth.DefaultSessionIdleTTL.
	SessionIdleTTL time.Duration
	// TrustedProxies lists the addresses of reverse proxies (IPs or CIDRs) whose
	// X-Forwarded-For header is trusted. Empty means "no proxy": the header is
	// ignored and rate limits key on the real peer address.
	TrustedProxies []string
	// AIDir stores AI settings and encrypted credentials. Empty means the user config dir.
	AIDir string
	// AutomationDir stores issue-automation policy and its audit trail.
	AutomationDir string
	// SecretKeyPath is the 0600 key file for settings-table encryption. Empty
	// resolves to <config dir>/secrets.key; CLANKER_GUARD_SECRET_KEY overrides it.
	SecretKeyPath string
	// AgentVersion overrides the version advertised in install commands. Empty
	// means "derive it": the dashboard's own version is the wrong answer, because
	// agent releases and server releases are versioned independently.
	AgentVersion string
	// ReleaseBase is the published artifact base URL. When empty the UI is told
	// that no artifacts are published yet instead of being shown fake commands.
	ReleaseBase string
	// GitLabPath is the GitLab integration file (0600, holds the access token).
	// Empty means the per-user default; tests set it to a temp dir.
	GitLabPath string
	// GitHubPath is the GitHub integration file (0600, holds the access token).
	GitHubPath string
	// Getenv overrides os.Getenv for integration credentials (tests).
	Getenv func(string) string
	// RetentionDays prunes stored assessments older than this. Zero uses
	// DefaultRetentionDays (365); a negative value keeps everything.
	RetentionDays int
	// BackupDir is where POST /api/maintenance/backup writes a snapshot. Empty disables it.
	BackupDir string
	// MaxConcurrentScans bounds how many assessments execute at once. Zero uses 4.
	MaxConcurrentScans int
	// DisableBackgroundJobs stops the maintenance ticker (tests and one-shot CLIs).
	DisableBackgroundJobs bool
	// Logger receives request and job logs.
	Logger *slog.Logger
	// Now is injectable for tests.
	Now func() time.Time
	// RunScan overrides the assessment runner (tests). Defaults to scan.Run.
	RunScan func(ctx context.Context, opts scan.Options) (scan.Result, error)
}

// Server owns the store, the job manager and the HTTP mux.
type Server struct {
	opts    Options
	store   *intel.Store
	improve *improve.Engine
	jobs    *jobManager
	scanSem chan struct{}
	mux     *http.ServeMux
	// syncMu serialises scheduled and manual intelligence syncs so two runs
	// never double-spend the NVD rate limit.
	syncMu sync.Mutex
	// syncWG tracks sync goroutines so tests can wait for completion
	// deterministically instead of polling. Production never waits on it.
	syncWG sync.WaitGroup
	// bgCtx is the server-owned lifetime for background work. Close cancels it
	// so detached syncs still stop promptly on shutdown.
	bgCtx    context.Context
	bgCancel context.CancelFunc
	// registry tracks running intelligence sync jobs for the dashboard.
	registry *syncRegistry
	// snapshot caches the filtered intelligence snapshot agents pull.
	snapshot snapshotCache
	// readModelMu serializes projection/allocation of pending read-model hosts.
	readModelMu sync.Mutex
	// bgLoopMu protects background loop status/panic supervision.
	bgLoopMu sync.Mutex
	bgLoops  map[string]*bgLoopStatus
	// maintenanceRun is a single-flight gate for maintenance sweeps.
	maintenanceRun sync.Mutex
	derivationMu   sync.Mutex
	// syncViewCached memoizes the intelligence status view between polls.
	syncViewCached *intelSyncView
	syncViewAt     time.Time
	syncViewMu     sync.Mutex
	log            *slog.Logger
	started        time.Time
	auth           *auth.Store
	logins         *loginLimiter
	fleet          *fleet.Store
	// enrollLimiter throttles enrollment-token guessing per source address.
	enrollLimiter *loginLimiter
	// presence tracks agents holding an open claim request (reachability).
	presence *presence
	// trustedProxies are the peers whose X-Forwarded-For header is believed.
	trustedProxies []*net.IPNet
	// remediate owns asset ownership and remediation work items.
	remediate *remediate.Store
	// tickets links findings to GitLab issues.
	tickets *ticketing.Store
	// trends owns immutable per-asset vulnerability snapshots.
	trends *trends.Store
	// ai holds provider settings and encrypted credentials (lazy: the directory may not
	// exist until an operator configures a provider).
	ai   *aihub.Store
	aiMu sync.Mutex
	// secrets encrypts long-lived settings secrets (NVD key, webhook secret).
	secrets *secretbox.Box
	// issueAuto holds the "Create Issues for Me" policy and its audit trail.
	issueAuto    *automation.Store
	automationMu sync.Mutex
	// getenv reads the deployment environment for integration credentials (tests inject
	// their own so a developer's GITLAB_TOKEN cannot change a test outcome).
	getenv func(string) string
	// metrics holds bounded-cardinality HTTP request counters/histograms.
	metrics *httpMetrics
}

// New opens the store and returns a ready server.
func New(opts Options) (*Server, error) {
	if opts.CachePath == "" {
		opts.CachePath = scan.DefaultCachePath()
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.RunScan == nil {
		opts.RunScan = scan.Run
	}
	if opts.MaxConcurrentScans <= 0 {
		opts.MaxConcurrentScans = 4
	}
	if opts.RetentionDays == 0 {
		opts.RetentionDays = DefaultRetentionDays
	} else if opts.RetentionDays < 0 {
		opts.RetentionDays = 0
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = auth.DefaultSessionTTL
	}
	if opts.SessionIdleTTL <= 0 {
		opts.SessionIdleTTL = auth.DefaultSessionIdleTTL
	}
	trustedProxies, err := parseTrustedProxies(opts.TrustedProxies)
	if err != nil {
		return nil, err
	}
	// A missing credential file is the normal token-only/loopback case, not an
	// error: password sign-in is simply switched off.
	if opts.Auth == nil && opts.AuthPath != "" {
		st, err := auth.Load(opts.AuthPath)
		switch {
		case errors.Is(err, auth.ErrNotConfigured):
		case err != nil:
			return nil, fmt.Errorf("load password credentials: %w", err)
		default:
			opts.Auth = st
		}
	}
	store, err := intel.OpenStore(opts.CachePath)
	if err != nil {
		return nil, fmt.Errorf("open cache: %w", err)
	}
	// Scan jobs exist only inside this process: a row still marked 'running'
	// when a new process starts was orphaned by a crash or restart. Mark it
	// failed so the scans list never shows a job running forever.
	if n, err := store.FailOrphanedJobs(context.Background()); err != nil {
		opts.Logger.Warn("could not mark orphaned scan jobs as failed", "err", err)
	} else if n > 0 {
		opts.Logger.Warn("marked orphaned scan jobs as failed", "count", n)
	}
	improveEngine, err := improve.New(store)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise improvement engine: %w", err)
	}
	s := &Server{
		opts:           opts,
		store:          store,
		improve:        improveEngine,
		jobs:           newJobManager(),
		scanSem:        make(chan struct{}, opts.MaxConcurrentScans),
		getenv:         opts.Getenv,
		mux:            http.NewServeMux(),
		log:            opts.Logger,
		started:        opts.Now(),
		auth:           opts.Auth,
		logins:         newLoginLimiter(loginMaxFailures, loginLimitWindow),
		enrollLimiter:  newLoginLimiter(agentEnrollFailures, loginLimitWindow),
		presence:       newPresence(),
		trustedProxies: trustedProxies,
		metrics:        newHTTPMetrics(),
	}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	// The fleet registry lives in the same SQLite file as scan history, so an
	// ingested report and the endpoint that sent it commit against one writer.
	fleetStore, err := fleet.New(store.DB())
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise fleet registry: %w", err)
	}
	s.fleet = fleetStore
	// Mirror existing endpoint tasks and stored reports into the scan-job
	// timeline so historical scans do not vanish from the dashboard after this
	// tracking is introduced. The sweep is idempotent and uses the database the
	// server already opened; a failure is logged rather than blocking startup.
	if err := s.backfillScanJobs(context.Background()); err != nil {
		s.log.Warn("backfill scan jobs failed", "err", err)
	}
	// Ownership and remediation work live in the same SQLite file as history, so a
	// report, the items derived from it and the ownership they route on commit
	// against one writer.
	remStore, err := remediate.New(store.DB())
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise remediation store: %w", err)
	}
	s.remediate = remStore
	ticketStore, err := ticketing.New(store.DB())
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise ticket store: %w", err)
	}
	s.tickets = ticketStore
	trendStore, err := trends.New(store.DB())
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise vulnerability trends store: %w", err)
	}
	s.trends = trendStore
	if s.getenv == nil {
		s.getenv = os.Getenv
	}
	if s.auth != nil {
		if mode, insecure := s.auth.InsecurePerms(); insecure {
			s.log.Warn("credential file is readable by other accounts; run: chmod 600",
				"path", s.auth.Path(), "mode", mode.String())
		}
	}
	box, err := secretbox.LoadOrCreate(secretKeyPath(opts))
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise secret encryption: %w", err)
	}
	s.secrets = box
	s.migrateStoredSecrets()
	s.registry = newSyncRegistry()
	_ = intel.EnsureSyncRunSchema(store.DB())
	s.routes()
	if err := s.initializeReadModel(context.Background()); err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise read model: %w", err)
	}
	if err := schemapkg.Ensure(context.Background(), store.DB()); err != nil {
		store.Close()
		return nil, fmt.Errorf("initialise schema version: %w", err)
	}
	// Reports ingested before the collector stopped reading distro-managed Python paths left
	// findings against a package pip does not own; close those work items honestly.
	s.sweepDistroPythonDuplicates(context.Background())
	// Derivation outbox: enqueue existing reports without a completed derivation
	// and repair pending/failed rows at startup, then periodically. This replaces
	// the old startup-only remediation/trend backfills; both are idempotent and
	// now share one durable retry path.
	s.startDerivations()
	// Expired exceptions, retention and the notification digest: the jobs that must not
	// depend on somebody remembering to click something.
	s.startMaintenance()
	// Vulnerability intelligence refreshes itself on a schedule; the same jobs nobody
	// remembers to run by hand.
	s.startIntelligenceSync()
	// The intelligence snapshot is what agents pull instead of syncing NVD
	// themselves. Warm it in the background so a pull never waits on (or
	// times out during) a multi-minute cold build. Tests disable background
	// jobs, so they keep the explicit synchronous build.
	if !s.opts.DisableBackgroundJobs {
		s.adoptSnapshot()
		s.runGuarded("snapshot_warm", func() { s.ensureSnapshotWarm(false) })
	}
	return s, nil
}

// Close cancels background work and releases resources held by the server.
func (s *Server) Close() error {
	if s.bgCancel != nil {
		s.bgCancel()
	}
	return s.store.Close()
}

// Handler returns the fully wired HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.middleware(s.mux)
}

// Listen starts the server on addr. A non-loopback listener requires a token so
// that scan-triggering endpoints are never exposed unauthenticated.
func (s *Server) Listen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host != "" && host != "127.0.0.1" && host != "localhost" && host != "::1" {
		if !s.authRequired() {
			return fmt.Errorf("refusing to listen on %s without authentication: set CLANKER_GUARD_TOKEN or create a password with `clanker vuln auth set-password`", addr)
		}
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// A request body is small (reports are the exception, capped separately), and a
		// claim hold is at most 30s, so the write deadline has to clear that.
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	s.log.Info("clanker guard api listening", "addr", addr, "web_dir", s.opts.WebDir)
	return srv.ListenAndServe()
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/ready", s.handleReady)
	s.mux.HandleFunc("GET /api/auth/session", s.handleAuthSession)
	s.mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("GET /api/auth/sessions", s.handleAuthSessions)
	s.mux.HandleFunc("POST /api/auth/logout-all", s.handleAuthLogoutAll)
	s.mux.HandleFunc("GET /api/account", s.handleAccountGet)
	s.mux.HandleFunc("PATCH /api/account", s.handleAccountUpdate)
	s.mux.HandleFunc("POST /api/account/password", s.handleAccountPassword)
	s.mux.HandleFunc("POST /api/account/sessions/revoke-others", s.handleAccountRevokeOtherSessions)
	s.mux.HandleFunc("GET /api/meta", s.handleMeta)

	s.mux.HandleFunc("GET /api/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/assets", s.handleAssets)
	s.mux.HandleFunc("GET /api/assets/{host}", s.handleAssetDetail)
	s.mux.HandleFunc("GET /api/scan-targets", s.handleScanTargets)
	s.mux.HandleFunc("POST /api/scan-targets/summary", s.handleScanTargetSummary)
	s.mux.HandleFunc("GET /api/assets/{host}/vulnerability-trends", s.handleAssetVulnerabilityTrends)
	s.mux.HandleFunc("GET /api/vulnerabilities", s.handleVulnerabilities)
	s.mux.HandleFunc("GET /api/vulnerabilities/{id}", s.handleVulnerabilityDetail)

	s.mux.HandleFunc("GET /api/scans", s.handleScans)
	s.mux.HandleFunc("POST /api/scans", s.handleStartScan)
	s.mux.HandleFunc("GET /api/scans/{id}", s.handleScanDetail)
	s.mux.HandleFunc("POST /api/scans/{id}/cancel", s.handleCancelScan)

	s.mux.HandleFunc("GET /api/reports", s.handleReports)
	s.mux.HandleFunc("GET /api/reports/{id}", s.handleReport)
	s.mux.HandleFunc("GET /api/reports/{id}/export", s.handleReportExport)
	s.mux.HandleFunc("GET /api/software/export", s.handleSoftwareExport)

	// Remediation orchestration: ownership, work items, SLA policy.
	s.mux.HandleFunc("GET /api/ownership", s.handleOwnershipList)
	s.mux.HandleFunc("GET /api/ownership/{host}", s.handleOwnershipGet)
	s.mux.HandleFunc("PUT /api/ownership/{host}", s.handleOwnershipPut)
	s.mux.HandleFunc("POST /api/ownership/bulk", s.handleOwnershipBulk)
	s.mux.HandleFunc("GET /api/remediation", s.handleRemediationList)
	s.mux.HandleFunc("GET /api/remediation/summary", s.handleRemediationSummary)
	s.mux.HandleFunc("GET /api/remediation/groups", s.handleRemediationGroups)
	s.mux.HandleFunc("GET /api/metrics", s.handleMetrics)
	s.mux.HandleFunc("GET /api/operations/metrics", s.handleOperationalMetrics)
	s.mux.HandleFunc("GET /api/remediation/policy", s.handleRemediationPolicy)
	s.mux.HandleFunc("PUT /api/remediation/policy", s.handleRemediationPolicy)
	s.mux.HandleFunc("GET /api/remediation/{id}", s.handleRemediationGet)
	s.mux.HandleFunc("PATCH /api/remediation/{id}", s.handleRemediationPatch)
	s.mux.HandleFunc("POST /api/remediation/{id}/verify", s.handleRemediationVerify)
	s.mux.HandleFunc("POST /api/remediation/{id}/accept", s.handleRemediationAccept)
	s.mux.HandleFunc("POST /api/remediation/groups/action", s.handleRemediationGroupAction)

	// GitLab ticketing: configuration, connection test, and issues.
	s.mux.HandleFunc("GET /api/integrations/gitlab", s.handleGitLabGet)
	s.mux.HandleFunc("PUT /api/integrations/gitlab", s.handleGitLabPut)
	s.mux.HandleFunc("POST /api/integrations/gitlab/test", s.handleGitLabTest)
	s.mux.HandleFunc("GET /api/integrations/gitlab/projects", s.handleGitLabProjects)
	s.mux.HandleFunc("GET /api/integrations/gitlab/users", s.handleGitLabUsers)
	s.mux.HandleFunc("POST /api/integrations/gitlab/preview", s.handleGitLabPreview)
	s.mux.HandleFunc("GET /api/integrations/gitlab/tickets", s.handleGitLabTickets)
	s.mux.HandleFunc("POST /api/integrations/gitlab/tickets", s.handleGitLabCreateTicket)
	s.mux.HandleFunc("POST /api/integrations/gitlab/group-tickets", s.handleGitLabCreateGroupTicket)

	// AI providers and issue automation. Credentials go in through these routes and
	// never come back out: every response carries a mask.
	s.mux.HandleFunc("GET /api/settings/ai", s.handleAISettingsGet)
	s.mux.HandleFunc("PUT /api/settings/ai", s.handleAISettingsPut)
	s.mux.HandleFunc("PUT /api/settings/ai/credential", s.handleAICredentialPut)
	s.mux.HandleFunc("DELETE /api/settings/ai/credential", s.handleAICredentialDelete)
	s.mux.HandleFunc("POST /api/settings/ai/test", s.handleAITest)
	s.mux.HandleFunc("GET /api/settings/nvd-key", s.handleNVDKeyGet)
	s.mux.HandleFunc("PUT /api/settings/nvd-key", s.handleNVDKeyPut)
	s.mux.HandleFunc("GET /api/intel/sync", s.handleIntelSyncStatus)
	s.mux.HandleFunc("GET /api/intel/snapshot", s.handleIntelSnapshot)
	s.mux.HandleFunc("GET /api/intel/sync/history", s.handleIntelSyncHistory)
	s.mux.HandleFunc("POST /api/intel/sync/{source}", s.handleIntelSyncStart)
	s.mux.HandleFunc("POST /api/intel/sync/{source}/cancel", s.handleIntelSyncCancel)
	s.mux.HandleFunc("GET /api/settings/ai/models", s.handleAIModels)
	s.mux.HandleFunc("POST /api/settings/ai/models/refresh", s.handleAIModelsRefresh)
	s.mux.HandleFunc("GET /api/settings/automation", s.handleAutomationGet)
	s.mux.HandleFunc("PUT /api/settings/automation", s.handleAutomationPut)
	s.mux.HandleFunc("POST /api/settings/automation/preview", s.handleAutomationPreview)
	s.mux.HandleFunc("POST /api/settings/automation/run", s.handleAutomationRun)
	s.mux.HandleFunc("GET /api/settings/automation/audit", s.handleAutomationAudit)
	s.mux.HandleFunc("POST /api/integrations/gitlab/tickets/{id}/refresh", s.handleGitLabTicketRefresh)

	// Vendor-neutral ticketing API. GitLab routes delegate to the legacy handlers
	// so existing integrations remain byte-compatible; GitHub and future
	// providers use the shared Provider/Creator path.
	s.mux.HandleFunc("GET /api/integrations/ticketing/providers", s.handleTicketingProviders)
	s.mux.HandleFunc("GET /api/integrations/ticketing/{provider}", s.handleTicketingGet)
	s.mux.HandleFunc("PUT /api/integrations/ticketing/{provider}", s.handleTicketingPut)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/test", s.handleTicketingTest)
	s.mux.HandleFunc("GET /api/integrations/ticketing/{provider}/projects", s.handleTicketingProjects)
	s.mux.HandleFunc("GET /api/integrations/ticketing/{provider}/users", s.handleTicketingUsers)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/preview", s.handleTicketingPreview)
	s.mux.HandleFunc("GET /api/integrations/ticketing/{provider}/tickets", s.handleTicketingTickets)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/tickets", s.handleTicketingCreateTicket)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/group-ticket", s.handleTicketingCreateGroupTicket)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/tickets/link", s.handleTicketingLinkTicket)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/tickets/{id}/refresh", s.handleTicketingTicketRefresh)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/tickets/{id}/close", s.handleTicketingTicketClose)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/tickets/{id}/reopen", s.handleTicketingTicketReopen)
	s.mux.HandleFunc("POST /api/integrations/ticketing/{provider}/tickets/{id}/comments", s.handleTicketingTicketComment)

	s.mux.HandleFunc("GET /api/feeds", s.handleFeeds)
	s.mux.HandleFunc("POST /api/feeds/update", s.handleFeedUpdate)

	// Endpoint fleet: agents authenticate with their own bearer token (checked in
	// the handler), the operator manages them through the dashboard session.
	s.mux.HandleFunc("POST /api/agents/enroll", s.handleAgentEnroll)
	s.mux.HandleFunc("POST /api/agents/checkin", s.handleAgentCheckin)
	s.mux.HandleFunc("POST /api/agents/report", s.handleAgentReport)
	s.mux.HandleFunc("GET /api/agents", s.handleAgents)
	s.mux.HandleFunc("POST /api/agents/{id}/revoke", s.handleAgentRevoke)
	s.mux.HandleFunc("DELETE /api/agents/{id}", s.handleAgentRemove)
	s.mux.HandleFunc("POST /api/agents/scan-batch", s.handleQueueScanBatch)
	s.mux.HandleFunc("POST /api/agents/scan-status", s.handleAgentTaskStatus)
	s.mux.HandleFunc("POST /api/agents/{id}/scan", s.handleAgentQueueScan)
	s.mux.HandleFunc("POST /api/agents/{id}/scan/cancel", s.handleAgentCancelScan)
	s.mux.HandleFunc("POST /api/agents/tasks/claim", s.handleAgentClaimTask)
	s.mux.HandleFunc("POST /api/agents/tasks/complete", s.handleAgentCompleteTask)
	s.mux.HandleFunc("POST /api/agents/tasks/requeue", s.handleAgentTaskRequeue)
	s.mux.HandleFunc("GET /api/agent/download/{version}/{asset}", s.handleAgentArtifactDownload)
	s.mux.HandleFunc("GET /api/agents/{id}/events", s.handleAgentEvents)
	s.mux.HandleFunc("POST /api/agents/enroll-token", s.handleEnrollTokenRotate)
	// Kept as an alias so existing tooling keeps working; both mint a new token.
	s.mux.HandleFunc("POST /api/agents/enroll-token/rotate", s.handleEnrollTokenRotate)
	s.mux.HandleFunc("GET /api/access/me", s.handleAccessMe)
	s.mux.HandleFunc("GET /api/users", s.handleUsersList)
	s.mux.HandleFunc("POST /api/users", s.handleUserCreate)
	s.mux.HandleFunc("PATCH /api/users/{username}", s.handleUserUpdate)
	s.mux.HandleFunc("DELETE /api/users/{username}", s.handleUserDelete)
	s.mux.HandleFunc("POST /api/users/{username}/sessions/revoke", s.handleUserSessionsRevoke)
	s.mux.HandleFunc("GET /api/audit", s.handleAudit)
	s.mux.HandleFunc("GET /api/audit/export", s.handleAuditExport)
	s.mux.HandleFunc("POST /api/maintenance/run", s.handleMaintenanceRun)
	s.mux.HandleFunc("POST /api/maintenance/backup", s.handleBackup)
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	s.mux.HandleFunc("POST /api/ask", s.handleAsk)

	// Continuous improvement: analyst feedback, proposals, quality metrics.
	s.mux.HandleFunc("POST /api/vulnerabilities/{id}/feedback", s.handleFindingFeedback)
	s.mux.HandleFunc("GET /api/vulnerabilities/{id}/history", s.handleFindingHistory)
	s.mux.HandleFunc("DELETE /api/vulnerabilities/{id}/feedback", s.handleDeleteFeedback)
	s.mux.HandleFunc("GET /api/improvements", s.handleImprovements)
	s.mux.HandleFunc("GET /api/improvements/{id}", s.handleImprovement)
	s.mux.HandleFunc("POST /api/improvements/{id}/transition", s.handleImprovementTransition)
	s.mux.HandleFunc("POST /api/improvements/{id}/evaluate", s.handleImprovementEvaluate)
	s.mux.HandleFunc("GET /api/quality", s.handleQuality)
	s.mux.HandleFunc("GET /api/feedback/export", s.handleFeedbackExport)

	// Static SPA (built frontend). Missing build renders a helpful page.
	s.mux.HandleFunc("/", s.handleStatic)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := requestIDFor(r)
		w.Header().Set(requestIDHeader, requestID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		// The app serves only its own bundle: no third-party scripts, no inline script.
		// style-src allows inline styles because Radix sets them as attributes.
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; "+
				"base-uri 'self'; form-action 'self'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.requestIsHTTPS(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Liveness and the sign-in endpoints are unauthenticated on purpose: the
		// login page has to reach them before a session exists. None of them
		// exposes assessment data.
		needsAuth := strings.HasPrefix(r.URL.Path, "/api/") && !publicPath(r.URL.Path)
		if needsAuth && s.authRequired() {
			method, sess := s.authenticate(r)
			switch {
			case method == authNone:
				s.log.Warn("unauthenticated api request", "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r))
				writeError(w, http.StatusUnauthorized, "unauthorized", "sign in or send a valid X-Guard-Token")
				return
			case method == authViaCookie && !cookieMutationAllowed(r):
				s.log.Warn("cross-site state change refused", "method", r.Method, "path", r.URL.Path, "origin", r.Header.Get("Origin"))
				writeError(w, http.StatusForbidden, "cross_site_request", "state-changing requests must come from the dashboard itself")
				return
			}
			// Roles: the shared deployment token is always allowed (it is the server
			// secret); a session is allowed only what its role grants.
			if method == authViaCookie {
				if need := requiredPermission(r); !sess.Role.Allows(need) {
					s.log.Warn("insufficient role", "user", sess.Username, "role", sess.Role,
						"method", r.Method, "path", r.URL.Path, "needs", need.String())
					writeError(w, http.StatusForbidden, "insufficient_role",
						"this account ("+string(sess.Role)+") cannot "+need.Verb()+" that")
					return
				}
			}
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic serving request", "request_id", requestID, "path", r.URL.Path, "panic", p)
				writeError(rec, http.StatusInternalServerError, "internal_error", "unexpected server error")
			}
			duration := time.Since(start)
			if s.metrics != nil {
				s.metrics.observe(r.Method, rec.status, duration)
			}
			s.log.Debug("http", "request_id", requestID, "method", r.Method, "path", r.URL.Path, "status", rec.status,
				"duration_ms", duration.Milliseconds())
			if rec.status >= 500 {
				s.log.Warn("http server error", "request_id", requestID, "method", r.Method, "path", r.URL.Path,
					"status", rec.status, "duration_ms", duration.Milliseconds())
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

// publicPath matches the public-API allowlist, including wildcard entries
// that end in "/" (e.g. the agent artifact mirror under /api/agent/download/).
func publicPath(p string) bool {
	if publicAPIPaths[p] {
		return true
	}
	for k := range publicAPIPaths {
		if strings.HasSuffix(k, "/") && strings.HasPrefix(p, k) {
			return true
		}
	}
	return false
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// ---------------------------------------------------------------- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: msg, Code: code})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	pending, failed, _, _ := s.store.DerivationSummary(r.Context())
	status := "ok"
	if failed > 0 {
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              status,
		"uptime":              s.opts.Now().Sub(s.started).String(),
		"version":             s.opts.ToolVersion,
		"derivations":         s.derivationStatusNow(r.Context()),
		"derivations_pending": pending,
	})
}

// handleReady is the load-balancer readiness probe. Unlike /api/health
// (liveness), it checks the database, schema version, writable directories,
// and failed derivations. Error details are logged, not exposed publicly.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	report := s.readyCheck(r.Context())
	code := http.StatusOK
	if !report.Ready {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, report)
}

const schemaCurrentVersion = schema.CurrentVersion

func (s *Server) schemaVersion(ctx context.Context) (int, error) {
	return schema.Version(ctx, s.store.DB())
}

func (s *Server) checkWritableDirs() error {
	dir := filepath.Dir(s.opts.CachePath)
	if s.opts.CachePath == "" || s.opts.CachePath == ":memory:" {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(dir, ".ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// buildCapabilities is the single authoritative list of what this build
// implements. Values describe build capability, not per-request configuration:
// whether a feature is configured or enabled (release base, token, AI provider)
// is reported separately in /api/settings and the release block of /api/meta.
// Every endpoint that advertises capabilities must read from here so the
// Settings page and the New Scan interface cannot disagree.
var buildCapabilities = map[string]bool{
	"local_scan":   true,
	"network_scan": true,
	"sbom_scan":    true,
	"llm":          false,
	"agent_push":   true,
}

// capabilities returns a copy so callers cannot mutate the authoritative map.
func (s *Server) capabilities() map[string]bool {
	out := make(map[string]bool, len(buildCapabilities))
	for name, available := range buildCapabilities {
		out[name] = available
	}
	return out
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	// Capabilities are advertised honestly so the UI can disable what this build
	// does not implement instead of pretending it works.
	writeJSON(w, http.StatusOK, map[string]any{
		"tool":         "clanker-guard",
		"version":      s.opts.ToolVersion,
		"cache":        s.opts.CachePath,
		"web_dir":      s.opts.WebDir,
		"capabilities": s.capabilities(),
		"read_model":   s.readModelStatusNow(r.Context()),
		"derivations":  s.derivationStatusNow(r.Context()),
		"background":   s.backgroundStatusNow(),
		"release": map[string]any{
			"published": s.opts.ReleaseBase != "",
			"base_url":  s.opts.ReleaseBase,
		},
	})
}

// serveStatic serves the built SPA with a history-API fallback.
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.opts.WebDir == "" {
		s.renderBuildHint(w)
		return
	}
	clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	if clean == "." || clean == "" {
		clean = "index.html"
	}
	// Prevent path traversal: only serve inside WebDir.
	full := filepath.Join(s.opts.WebDir, clean)
	if !strings.HasPrefix(full, filepath.Clean(s.opts.WebDir)+string(os.PathSeparator)) && full != filepath.Join(s.opts.WebDir, "index.html") {
		http.NotFound(w, r)
		return
	}
	if st, err := os.Stat(full); err == nil && !st.IsDir() { // #nosec G703 -- full is cleaned and verified inside WebDir by the prefix guard above
		// Hashed assets are immutable; the shell must be revalidated so a rebuilt
		// interface is picked up without a hard refresh.
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeFile(w, r, full) // #nosec G703 -- full is cleaned and verified inside WebDir by the prefix guard above
		return
	}
	index := filepath.Join(s.opts.WebDir, "index.html")
	if _, err := os.Stat(index); err != nil {
		s.renderBuildHint(w)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, index)
}

func (s *Server) renderBuildHint(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Clanker Guard API</title>
<style>body{font-family:system-ui,sans-serif;max-width:46rem;margin:4rem auto;padding:0 1.5rem;color:#1f2933;line-height:1.6}
code{background:#f4f6f8;padding:.15rem .35rem;border-radius:4px}pre{background:#0f172a;color:#e2e8f0;padding:1rem;border-radius:8px;overflow:auto}</style>
</head><body>
<h1>Clanker Guard API is running</h1>
<p>The web interface has not been built yet. Build it once:</p>
<pre>cd web
npm install
npm run build</pre>
<p>Then restart with <code>clanker vuln serve --web-dir web/dist</code>.</p>
<p>API: <code>GET /api/overview</code> · <code>GET /api/vulnerabilities</code> · <code>POST /api/scans</code></p>
</body></html>`)
}
