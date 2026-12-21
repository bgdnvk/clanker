package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/service"
)

// Administrative commands: status, health, diagnostics, test-connection,
// config, logs, sync and repair. They share one engine (internal/vuln/agent
// admin.go) and one exit-code contract so scripts can rely on the numbers.

// adminStatus is the JSON shape of `status --json`.
type adminStatus struct {
	Version    string `json:"version"`
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	AgentID    string `json:"agent_id,omitempty"`
	Registered bool   `json:"registered"`
	Service    struct {
		Platform  string `json:"platform"`
		Installed bool   `json:"installed"`
		Enabled   bool   `json:"enabled"`
		Running   bool   `json:"running"`
		Detail    string `json:"detail,omitempty"`
	} `json:"service"`
	Server        string           `json:"server,omitempty"`
	TLS           string           `json:"tls"`
	Heartbeat     *agent.Heartbeat `json:"heartbeat,omitempty"`
	HeartbeatAgeS int64            `json:"heartbeat_age_seconds,omitempty"`
	LastReportID  string           `json:"last_report_id,omitempty"`
	LastReportAt  string           `json:"last_report_at,omitempty"`
	Queue         agent.QueueState `json:"queue"`
	PendingTasks  string           `json:"pending_tasks"` // "n/a while not watching"
	Overall       string           `json:"overall"`
	ExitCode      int              `json:"exit_code"`
}

func buildAdminStatus(cfg agent.Config) (adminStatus, error) {
	return statusForConfig(cfg, "")
}

func statusForConfig(cfg agent.Config, config string) (adminStatus, error) {
	st := adminStatus{
		Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH,
		TLS: "n/a", PendingTasks: "n/a while not watching",
		Overall: "unknown", ExitCode: agent.ExitGeneral,
	}
	if h, err := os.Hostname(); err == nil {
		st.Hostname = h
	}
	st.Registered = cfg.AgentID != ""
	st.AgentID = cfg.AgentID
	st.Server = cfg.Server
	queueConfig := config
	if queueConfig == "" {
		queueConfig = agent.ConfigPath()
	}
	st.Queue = agent.QueueSummary(queueConfig)
	if u := strings.TrimRight(cfg.Server, "/"); u != "" {
		if strings.HasPrefix(u, "https://") {
			st.TLS = "https"
		} else if strings.HasPrefix(u, "http://") {
			st.TLS = "plain-http"
		}
	}
	if hb, ok, err := agent.LoadHeartbeatAt(config); err == nil && ok && hb.AgentID == cfg.AgentID && hb.Server == cfg.Server {
		st.Heartbeat = &hb
		st.HeartbeatAgeS = int64(time.Since(hb.At).Seconds())
	}
	// The newest stored assessment tells the "last scan" story and the
	// operating system's real name.
	cache := scanCachePath()
	if s, err := intel.OpenStore(cache); err == nil {
		if rec, rep, ok := latestRunWithReport(s); ok {
			st.LastReportID = rec.ID
			st.LastReportAt = rec.FinishedAt.UTC().Format(time.RFC3339)
			if rep.Inventory.Asset.OS != "" {
				st.OS = rep.Inventory.Asset.OS
				if rep.Inventory.Asset.OSVersion != "" {
					st.OS += " " + rep.Inventory.Asset.OSVersion
				}
			}
		}
		s.Close()
	}

	// Service state: the platform manager's own answer.
	exe, err := os.Executable()
	if err == nil {
		if config == "" {
			config = agent.ConfigPath()
		}
		mgr := service.New(exe, config)
		svc := mgr.Current(context.Background())
		st.Service.Platform = svc.Platform
		st.Service.Installed = svc.Installed
		st.Service.Enabled = svc.Enabled
		st.Service.Running = svc.Running
		st.Service.Detail = svc.Detail
	}

	// On Windows the per-config watcher lock is authoritative. A recent
	// heartbeat can outlive a stopped watcher, especially during upgrades.
	alive := st.Service.Running || (runtime.GOOS != "windows" && st.Heartbeat != nil && st.HeartbeatAgeS >= 0 && st.HeartbeatAgeS < 90)
	switch {
	case !st.Registered:
		st.Overall, st.ExitCode = "not registered", agent.ExitAuth
	case !alive && st.Service.Installed:
		st.Overall, st.ExitCode = "installed but stopped", agent.ExitStopped
	case !alive && !st.Service.Installed:
		st.Overall, st.ExitCode = "service not installed", agent.ExitStopped
	case st.Heartbeat == nil || st.HeartbeatAgeS < 0 || st.HeartbeatAgeS >= 600:
		st.Overall, st.ExitCode = "running but disconnected", agent.ExitConnectivity
	default:
		st.Overall, st.ExitCode = "healthy", agent.ExitOK
	}
	return st, nil
}

// cmdAdminStatus renders the comprehensive status summary.
func cmdAdminStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	cfg, err := agent.LoadConfig(configPathOr(configPath))
	if err != nil && !errors.Is(err, agent.ErrNotEnrolled) {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return agent.ExitConfig
	}
	st, err := statusForConfig(cfg, *configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return agent.ExitGeneral
	}
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(st)
		return st.ExitCode
	}
	fmt.Println("Clanker Guard Agent")
	fmt.Println("==========================================")
	fmt.Printf("Agent Version:       %s\n", st.Version)
	fmt.Printf("Hostname:            %s\n", st.Hostname)
	fmt.Printf("Operating System:    %s %s\n", st.OS, st.Arch)
	fmt.Printf("Agent ID:            %s\n", valueOrDash(st.AgentID))
	fmt.Printf("Service Status:      %s\n", serviceState(st))
	fmt.Printf("Startup Mode:        %s\n", enabledLabel(st.Service.Enabled))
	fmt.Printf("Registration:        %s\n", registeredLabel(st.Registered))
	fmt.Printf("Server Connection:   %s\n", serverState(st))
	fmt.Printf("TLS Validation:      %s\n", st.TLS)
	if st.Heartbeat != nil {
		fmt.Printf("Last Heartbeat:      %s\n", humanAgeS(st.HeartbeatAgeS))
	} else {
		fmt.Println("Last Heartbeat:      never")
	}
	if st.LastReportAt != "" {
		fmt.Printf("Last Scan:           %s (%s)\n", st.LastReportAt, st.LastReportID)
	} else {
		fmt.Println("Last Scan:           none recorded")
	}
	queueState := "ready"
	if st.Queue.Full {
		queueState = "FULL"
	}
	fmt.Printf("Queued Reports:      %d/%d (%d/%d bytes, %s)\n", st.Queue.Depth, st.Queue.MaxEntries, st.Queue.Bytes, st.Queue.MaxBytes, queueState)
	fmt.Printf("Pending Tasks:       %s\n", st.PendingTasks)
	fmt.Printf("Overall Health:      %s\n", strings.ToUpper(st.Overall))
	fmt.Println("==========================================")
	return st.ExitCode
}

// cmdHealth runs the read-only health assessment.
func cmdHealth(args []string) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	asJSON := fs.Bool("json", false, "machine-readable output")
	timeout := fs.Duration("timeout", 10*time.Second, "network timeout per check")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	out := runHealthChecks(configPathOr(configPath), *timeout)
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return out.ExitCode
	}
	for _, c := range out.Checks {
		tag := "PASS"
		switch c.Status {
		case "warn":
			tag = "WARN"
		case "fail":
			tag = "FAIL"
		}
		fmt.Printf("[%s] %s", tag, c.Name)
		if c.Detail != "" {
			fmt.Printf(" — %s", c.Detail)
		}
		fmt.Println()
	}
	fmt.Printf("\nOverall Health: %s\n", strings.ToUpper(out.Overall))
	if out.Action != "" {
		fmt.Printf("\nRecommended Action:\n%s\n", out.Action)
	}
	return out.ExitCode
}

// cmdDiagnostics runs every check plus the technical details an
// administrator needs for a support ticket.
func cmdDiagnostics(args []string) int {
	fs := flag.NewFlagSet("diagnostics", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	out := runHealthChecks(configPathOr(configPath), 10*time.Second)
	if *asJSON {
		payload := map[string]any{
			"health":      out,
			"binary":      os.Args[0],
			"config":      agent.SanitizeConfig(mustConfig(configPathOr(configPath))),
			"recent_logs": agent.ReadRecentLogs(20),
		}
		_ = json.NewEncoder(os.Stdout).Encode(payload)
		return out.ExitCode
	}
	// The human form: the health table, then the support details.
	if code := cmdHealth([]string{"--config", configPathOr(configPath)}); code != agent.ExitOK {
		_ = code
	}
	fmt.Println("\nTechnical details")
	fmt.Println("==========================================")
	fmt.Printf("Binary:     %s\n", os.Args[0])
	fmt.Printf("Version:    %s\n", version)
	cfg := mustConfig(configPathOr(configPath))
	fmt.Printf("Config:     %s (server %s, agent %s)\n", agent.ConfigPath(), cfg.Server, valueOrDash(cfg.AgentID))
	if logs := agent.ReadRecentLogs(10); len(logs) > 0 {
		fmt.Println("\nRecent log lines:")
		for _, l := range logs {
			fmt.Println("  " + l)
		}
	}
	return out.ExitCode
}

// cmdTestConnection checks reachability, transport and credential.
func cmdTestConnection(args []string) int {
	fs := flag.NewFlagSet("test-connection", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	asJSON := fs.Bool("json", false, "machine-readable output")
	timeout := fs.Duration("timeout", 10*time.Second, "network timeout")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	cfg, err := agent.LoadConfig(configPathOr(configPath))
	if err != nil {
		if errors.Is(err, agent.ErrNotEnrolled) {
			fmt.Fprintln(os.Stderr, "error: this agent is not enrolled; enroll first")
			return agent.ExitAuth
		}
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return agent.ExitConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	p := agent.ProbeConnection(ctx, cfg)
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(p)
	}
	switch {
	case !p.Reachable && p.Error == "":
		fmt.Println("server: unreachable")
	case p.Reachable && !p.Authenticated:
		fmt.Printf("server: reachable (%s, %dms), credential: REJECTED\n", p.TLS, p.Latency.Milliseconds())
		fmt.Printf("error: %s\n", p.Error)
	case p.Reachable && p.Authenticated:
		fmt.Printf("server: reachable (%s, %dms), credential: ACCEPTED\n", p.TLS, p.Latency.Milliseconds())
	default:
		fmt.Printf("error: %s\n", p.Error)
	}
	switch {
	case p.Reachable && p.Authenticated:
		return agent.ExitOK
	case p.Reachable:
		return agent.ExitAuth
	default:
		return agent.ExitConnectivity
	}
}

// cmdConfig prints the sanitized configuration.
func cmdConfig(args []string) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	cfg, err := agent.LoadConfig(configPathOr(configPath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return agent.ExitConfig
	}
	s := agent.SanitizeConfig(cfg)
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(s)
		return agent.ExitOK
	}
	fmt.Printf("config:        %s\n", s.ConfigPath)
	fmt.Printf("server:        %s\n", s.Server)
	fmt.Printf("agent id:      %s\n", valueOrDash(s.AgentID))
	fmt.Printf("host:          %s\n", valueOrDash(s.Host))
	fmt.Printf("credential:    %s\n", presentLabel(s.CredentialPresent))
	fmt.Printf("transport:     %s\n", map[bool]string{true: "https", false: "plain http"}[!s.AllowInsecureHTTP || strings.HasPrefix(s.Server, "https://")])
	fmt.Printf("auto update:   %v\n", s.AutoUpdate)
	fmt.Printf("pull intel:    %v\n", s.PullIntel)
	fmt.Printf("enrolled at:   %s\n", s.EnrolledAt.UTC().Format(time.RFC3339))
	return agent.ExitOK
}

// cmdLogs tails the agent's operational log.
func cmdLogs(args []string) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	n := fs.Int("n", 50, "number of lines (1-200)")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	lines := agent.ReadRecentLogs(*n)
	if len(lines) == 0 {
		fmt.Println("no log entries yet (the watcher and scans write the agent log)")
		return agent.ExitOK
	}
	for _, l := range lines {
		fmt.Println(l)
	}
	return agent.ExitOK
}

// cmdSync checks in and runs one pending task, if any — the scriptable
// one-shot version of the watcher.
func cmdSync(args []string) int {
	args = append([]string{"--once"}, args...)
	return cmdWatch(args)
}

// cmdRepair detects and fixes supported installation problems.
func cmdRepair(args []string) int {
	fs := flag.NewFlagSet("repair", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	dryRun := fs.Bool("dry-run", false, "show proposed changes without applying them")
	yes := fs.Bool("yes", false, "apply repairs without asking")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	path := configPathOr(configPath)
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return agent.ExitGeneral
	}
	mgr := service.New(exe, path)
	repairs := proposeRepairs(mgr, path)

	if len(repairs) == 0 {
		fmt.Println("nothing to repair: service registration, permissions and directories are correct")
		return agent.ExitOK
	}
	for _, r := range repairs {
		fmt.Printf("repair: %s — %s\n", r.name, r.detail)
		if !*dryRun {
			proceed := *yes
			if !proceed {
				fmt.Printf("apply? [y/N] ")
				var answer string
				fmt.Fscanln(os.Stdin, &answer)
				proceed = answer == "y" || answer == "Y" || answer == "yes"
			}
			if !proceed {
				fmt.Println("  skipped")
				continue
			}
			if err := r.apply(); err != nil {
				fmt.Fprintf(os.Stderr, "  error: %v\n", err)
				return agent.ExitGeneral
			}
			fmt.Println("  applied")
		}
	}
	if *dryRun {
		fmt.Println("dry run: no changes were made")
	}
	return agent.ExitOK
}

// repair is one proposed correction.
type repair struct {
	name, detail string
	apply        func() error
}

// proposeRepairs inspects the installation and returns the supported fixes,
// in a form both the interactive command and the tests can drive. It never
// touches credentials or identity.
func proposeRepairs(mgr *service.Manager, path string) []repair {
	ctx := context.Background()
	svc := mgr.Current(ctx)
	var repairs []repair

	if !svc.Installed {
		repairs = append(repairs, repair{
			name:   "service registration",
			detail: "no service registration was found; the endpoint is not reachable for dashboard scans",
			apply: func() error {
				if _, err := mgr.Install(ctx); err != nil {
					return err
				}
				return nil
			},
		})
	}
	// Windows directory access is governed by ACLs. Its synthetic Unix
	// mode bits cannot establish that a repair is needed.
	if st, err := os.Stat(filepath.Dir(path)); runtime.GOOS != "windows" && err == nil && st.Mode().Perm()&0o077 != 0 {
		repairs = append(repairs, repair{
			name:   "configuration directory permissions",
			detail: fmt.Sprintf("%s is readable by other accounts", filepath.Dir(path)),
			apply: func() error {
				return os.Chmod(filepath.Dir(path), 0o700)
			},
		})
	}
	if _, err := os.Stat(filepath.Dir(path)); errors.Is(err, os.ErrNotExist) {
		repairs = append(repairs, repair{
			name:   "configuration directory",
			detail: "the configuration directory is missing",
			apply: func() error {
				return os.MkdirAll(filepath.Dir(path), 0o700)
			},
		})
	}
	return repairs
}

// runHealthChecks executes the read-only assessment. Exit codes follow the
// documented contract: the worst problem wins.
func runHealthChecks(configPath string, timeout time.Duration) agent.HealthOutcome {
	out := agent.HealthOutcome{Overall: "unknown", ExitCode: agent.ExitGeneral}
	code := agent.ExitOK
	record := func(name, status, detail string, failCode int) {
		out.Checks = append(out.Checks, agent.HealthCheck{Name: name, Status: status, Detail: detail})
		if status == "fail" && failCode > code {
			code = failCode
		}
		if status == "warn" && failCode > code && failCode == agent.ExitDegraded {
			code = failCode
		}
	}

	cfg, err := agent.LoadConfig(configPath)
	if err != nil {
		if errors.Is(err, agent.ErrNotEnrolled) {
			record("Registration", "fail", "not enrolled; run: clanker-guard-agent enroll --server URL --enroll-token TOKEN", agent.ExitAuth)
		} else if errors.Is(err, agent.ErrInsecureConfig) {
			record("Configuration permissions", "fail", err.Error(), agent.ExitPermissions)
		} else {
			record("Configuration", "fail", "the configuration file is unreadable or invalid: "+err.Error(), agent.ExitConfig)
		}
		out.ExitCode = code
		out.Overall = "degraded"
		if out.ExitCode == agent.ExitAuth {
			out.Overall = "not registered"
		}
		out.Action = "Fix the configuration or enroll this endpoint, then run health again."
		return out
	}
	record("Configuration", "pass", "configuration file is valid", agent.ExitOK)

	// Service state.
	exe, _ := os.Executable()
	mgr := service.New(exe, configPath)
	svc := mgr.Current(context.Background())
	startAdvice := "Start the service: clanker-guard-agent service start"
	if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(svc.Path), ".cmd") {
		startAdvice = "The Startup shortcut runs at sign-in. Sign out and back in to start the watcher."
	}
	if svc.Running {
		record("Agent service", "pass", "running ("+svc.Platform+")", agent.ExitOK)
	} else if svc.Installed {
		record("Agent service", "fail", "installed but not running. "+startAdvice, agent.ExitStopped)
	} else {
		record("Agent service", "warn", "no service registration; the endpoint is reachable only while the watcher runs", agent.ExitDegraded)
	}

	// Permissions on the config file: credentials live there. Windows
	// profiles are protected by ACLs, not POSIX mode bits, so the bit check
	// only applies elsewhere.
	if runtime.GOOS == "windows" {
		record("Configuration permissions", "pass", "the user profile directory is protected by Windows ACLs", agent.ExitOK)
	} else if st, err := os.Stat(configPath); err == nil && st.Mode().Perm()&0o077 != 0 {
		record("Configuration permissions", "fail", "the configuration file is readable by other accounts", agent.ExitPermissions)
	} else {
		record("Configuration permissions", "pass", "configuration is private to this account", agent.ExitOK)
	}

	// Disk space for the intelligence cache.
	if free := freeDiskMB(filepath.Dir(configPath)); free >= 0 {
		if free < 500 {
			record("Disk space", "warn", fmt.Sprintf("%d MB free; the intelligence cache may not fit", free), agent.ExitDegraded)
		} else {
			record("Disk space", "pass", fmt.Sprintf("%d MB free", free), agent.ExitOK)
		}
	}

	// Transport + connectivity + credential, with real network calls.
	if err := agent.ValidateTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		record("Transport", "fail", err.Error(), agent.ExitConfig)
	} else if strings.HasPrefix(cfg.Server, "http://") {
		record("Transport", "warn", "plain HTTP (loopback or explicitly allowed); prefer an https:// server", agent.ExitDegraded)
	} else {
		record("Transport", "pass", "HTTPS with certificate verification", agent.ExitOK)
	}

	if err := agent.ResolveServerHost(cfg); err != nil {
		record("DNS", "fail", "cannot resolve the server hostname: "+err.Error(), agent.ExitConnectivity)
	} else {
		record("DNS", "pass", "server hostname resolves", agent.ExitOK)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	p := agent.ProbeConnection(ctx, cfg)
	switch {
	case p.Authenticated:
		record("Server connection", "pass", fmt.Sprintf("reachable (%s, %dms) and the credential is accepted", p.TLS, p.Latency.Milliseconds()), agent.ExitOK)
	case p.Reachable:
		record("Authentication", "fail", "the server rejected this agent's credential", agent.ExitAuth)
	default:
		record("Server connection", "fail", p.Error, agent.ExitConnectivity)
	}

	if hb, ok, err := agent.LoadHeartbeatAt(configPath); err == nil && ok && hb.AgentID == cfg.AgentID && hb.Server == cfg.Server {
		age := time.Since(hb.At)
		switch {
		case age < 5*time.Minute:
			record("Heartbeat", "pass", fmt.Sprintf("last heartbeat %s", humanAgeS(int64(age.Seconds()))), agent.ExitOK)
		case age < 30*time.Minute:
			record("Heartbeat", "warn", fmt.Sprintf("last heartbeat %s; the watcher may be stalled", humanAgeS(int64(age.Seconds()))), agent.ExitDegraded)
		default:
			record("Heartbeat", "warn", fmt.Sprintf("last heartbeat %s", humanAgeS(int64(age.Seconds()))), agent.ExitDegraded)
		}
	} else {
		record("Heartbeat", "warn", "no heartbeat recorded; the watcher has not run since this build", agent.ExitDegraded)
	}

	// /proc cannot count Windows watchers. The exclusive lock checked
	// above already identifies the sole watcher for this configuration.
	duplicates := 0
	if runtime.GOOS != "windows" {
		duplicates = duplicateProcesses()
		switch {
		case duplicates > 1:
			record("Duplicate processes", "fail", fmt.Sprintf("%d agent watcher processes are running; stop the extras", duplicates), agent.ExitGeneral)
		case duplicates == 1:
			record("Duplicate processes", "pass", "one watcher process", agent.ExitOK)
		default:
			record("Duplicate processes", "pass", "no duplicate agent processes", agent.ExitOK)
		}
	}

	out.ExitCode = code
	switch {
	case code == agent.ExitOK:
		out.Overall = "healthy"
	case code == agent.ExitStopped:
		out.Overall = "stopped"
	default:
		out.Overall = "degraded"
	}
	switch out.ExitCode {
	case agent.ExitAuth:
		out.Action = "Verify agent registration and authentication credentials: re-enroll with a fresh token from the dashboard (Settings → Agents)."
	case agent.ExitConnectivity:
		out.Action = "Check network access to the server and DNS resolution; the agent needs to reach " + cfg.Server + " over HTTPS."
	case agent.ExitStopped:
		out.Action = startAdvice
	case agent.ExitPermissions:
		out.Action = "Tighten permissions: chmod 600 " + configPath
	case agent.ExitDegraded:
		switch {
		case duplicates > 1:
			out.Action = fmt.Sprintf("Stop the extra agent watcher processes (%d running), then run health again.", duplicates)
		case !svc.Installed:
			out.Action = "Install the background service so this endpoint stays reachable: clanker-guard-agent service install (as root this installs a system unit), then verify with clanker-guard-agent health."
		default:
			out.Action = "Review the warnings above; the agent still assesses, but reachability may be limited."
		}
	case agent.ExitGeneral:
		if duplicates > 1 {
			out.Action = fmt.Sprintf("Stop the extra agent watcher processes (%d running), then run health again.", duplicates)
		}
	}
	return out
}

// --- small helpers ----------------------------------------------------------

func mustConfig(path string) agent.Config {
	cfg, err := agent.LoadConfig(path)
	if err != nil {
		return agent.Config{}
	}
	return cfg
}

func valueOrDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}

func presentLabel(v bool) string {
	if v {
		return "present (never displayed)"
	}
	return "missing"
}

func registeredLabel(v bool) string {
	if v {
		return "Registered"
	}
	return "Not registered"
}

func enabledLabel(v bool) string {
	if v {
		return "Automatic"
	}
	return "Manual"
}

func serviceState(st adminStatus) string {
	switch {
	case st.Service.Running:
		return "RUNNING"
	case st.Service.Installed:
		return "STOPPED"
	default:
		return "NOT INSTALLED"
	}
}

func serverState(st adminStatus) string {
	if st.Heartbeat != nil && st.HeartbeatAgeS >= 0 && st.HeartbeatAgeS < 600 {
		return "Connected"
	}
	if st.Heartbeat != nil {
		return "Disconnected"
	}
	return "Unknown"
}

func humanAgeS(seconds int64) string {
	switch {
	case seconds < 0:
		return "clock skew"
	case seconds < 60:
		return fmt.Sprintf("%d seconds ago", seconds)
	case seconds < 3600:
		return fmt.Sprintf("%d minutes ago", seconds/60)
	case seconds < 86400:
		return fmt.Sprintf("%d hours ago", seconds/3600)
	default:
		return fmt.Sprintf("%d days ago", seconds/86400)
	}
}

// duplicateProcesses counts OTHER long-lived agent watch processes for this
// installation. It deliberately ignores:
//   - the current process (running `health` must not count itself);
//   - one-shot commands (`scan`, `sync`, `status`, `health`, `watch --once`);
//   - procfs magic symlinks (`self`, `thread-self`) and non-PID entries;
//   - `/proc/<pid>/comm`, which Linux truncates at 15 bytes and which is not
//     reliable for a binary invoked through the `cgagent` symlink.
//
// Process identity comes from `/proc/<pid>/exe` (resolved) and/or a recognized
// agent executable basename in cmdline, and the subcommand is read from
// cmdline. On platforms without /proc it returns 0 (unknown, not alarming).
func duplicateProcesses() int {
	selfExe, err := os.Executable()
	if err == nil {
		if resolved, rerr := filepath.EvalSymlinks(selfExe); rerr == nil {
			selfExe = resolved
		}
	}
	return otherAgentWatcherProcesses("/proc", os.Getpid(), selfExe)
}

func otherAgentWatcherProcesses(procRoot string, selfPID int, selfExe string) int {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		dir := filepath.Join(procRoot, e.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "cmdline")) // #nosec G304 -- procRoot is /proc or a test temp root, and e.Name() passed strconv.Atoi (numeric PID) above
		if err != nil || len(raw) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if !isAgentWatcherArgs(args) {
			continue
		}
		if !sameAgentExecutable(dir, args, selfExe) {
			continue
		}
		n++
	}
	return n
}

// isAgentWatcherArgs reports whether argv is the long-lived watch loop. `sync`
// and `watch --once` are one-shot administrative/scripting commands and must
// not be reported as duplicate watchers.
func isAgentWatcherArgs(args []string) bool {
	if len(args) < 2 || args[1] != "watch" {
		return false
	}
	for _, arg := range args[2:] {
		if arg == "--once" {
			return false
		}
	}
	return true
}

func sameAgentExecutable(procDir string, args []string, selfExe string) bool {
	if target, err := os.Readlink(filepath.Join(procDir, "exe")); err == nil && target != "" {
		if resolved, rerr := filepath.EvalSymlinks(target); rerr == nil {
			target = resolved
		}
		if selfExe != "" && target == selfExe {
			return true
		}
		switch filepath.Base(target) {
		case "clanker-guard-agent", "cgagent":
			return true
		}
	}
	if len(args) > 0 {
		switch filepath.Base(args[0]) {
		case "clanker-guard-agent", "cgagent":
			return true
		}
	}
	return false
}

// latestRunWithReport returns the newest stored assessment and its report.
func latestRunWithReport(s *intel.Store) (intel.RunSummary, model.Report, bool) {
	rec, payload, err := s.LatestRun(context.Background(), "")
	if err != nil {
		return intel.RunSummary{}, model.Report{}, false
	}
	var rep model.Report
	if err := json.Unmarshal(payload, &rep); err != nil {
		return intel.RunSummary{ID: rec.ID, FinishedAt: rec.FinishedAt}, model.Report{}, true
	}
	return intel.RunSummary{ID: rec.ID, FinishedAt: rec.FinishedAt}, rep, true
}

func scanCachePath() string {
	return cacheOrDefault("")
}
