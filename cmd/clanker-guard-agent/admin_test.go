package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/service"
)

// TestSanitizeConfigNeverLeaksTheToken guards the one rule that matters most:
// no command may print the credential.
func TestSanitizeConfigNeverLeaksTheToken(t *testing.T) {
	const secret = "super-secret-agent-token"
	cfg := agent.Config{Server: "https://guard.example:8787", AgentID: "a1", Token: secret, AutoUpdate: true}
	s := agent.SanitizeConfig(cfg)
	if !s.CredentialPresent {
		t.Fatal("the presence flag must be true")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(s.Server, secret) {
		t.Fatal("the credential leaked into the sanitized config")
	}
}

// TestHeartbeatRoundTrip exercises the persisted heartbeat file.
func TestHeartbeatRoundTrip(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	h := agent.Heartbeat{At: time.Now().UTC(), Host: "h", AgentID: "a", Server: "https://s"}
	if err := agent.RecordHeartbeat(h); err != nil {
		t.Fatal(err)
	}
	got, ok, err := agent.LoadHeartbeat()
	if err != nil || !ok || got.AgentID != "a" {
		t.Fatalf("round trip: %+v %v %v", got, ok, err)
	}
}

// fakeServer builds an httptest server that behaves like a Clanker Guard
// server for connectivity probes.
func fakeServer(t *testing.T, mode string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/health":
			if mode == "down" {
				http.Error(w, "no", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok"}`))
		case "/api/agents/checkin":
			if mode == "reject" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestProbeConnectionStates(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		srv := fakeServer(t, "ok")
		defer srv.Close()
		cfg := agent.Config{Server: srv.URL, Token: "tok", AllowInsecureHTTP: true}
		p := agent.ProbeConnection(context.Background(), cfg)
		if !p.Reachable || !p.Authenticated {
			t.Fatalf("probe: %+v", p)
		}
	})
	t.Run("credential rejected", func(t *testing.T) {
		srv := fakeServer(t, "reject")
		defer srv.Close()
		cfg := agent.Config{Server: srv.URL, Token: "wrong", AllowInsecureHTTP: true}
		p := agent.ProbeConnection(context.Background(), cfg)
		if !p.Reachable || p.Authenticated {
			t.Fatalf("probe must report the rejection: %+v", p)
		}
	})
	t.Run("server down", func(t *testing.T) {
		srv := fakeServer(t, "down")
		defer srv.Close()
		cfg := agent.Config{Server: srv.URL, Token: "tok", AllowInsecureHTTP: true}
		p := agent.ProbeConnection(context.Background(), cfg)
		if p.Reachable {
			t.Fatalf("probe must report unreachable: %+v", p)
		}
	})
}

// TestHealthExitCodePriority pins the documented rule: the worst problem
// wins, and stopped beats degraded.
func TestHealthExitCodePriority(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	// No config at all: authentication failure outranks everything.
	out := runHealthChecks(filepath.Join(t.TempDir(), "missing.json"), time.Second)
	if out.ExitCode != agent.ExitAuth {
		t.Fatalf("missing enrollment must exit %d, got %d (%+v)", agent.ExitAuth, out.ExitCode, out.Checks)
	}

	// A valid config pointing at a dead server: connectivity failure.
	cfg := agent.Config{Server: "https://127.0.0.1:1", AgentID: "a", Token: "t"}
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := agent.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	out = runHealthChecks(path, time.Second)
	if out.ExitCode != agent.ExitConnectivity {
		t.Fatalf("dead server must exit %d, got %d", agent.ExitConnectivity, out.ExitCode)
	}
}

// TestRepairProposalsAndApply validates the controlled repair flow with an
// injected service manager: proposals are detected, dry-run changes nothing,
// and applying fixes only the named problems.
func TestRepairProposalsAndApply(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := agent.SaveConfig(cfgPath, agent.Config{Server: "https://s", AgentID: "a", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	// Make the config directory world-readable to trigger the permission repair.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := service.NewWithOS("/usr/bin/clanker-guard-agent", cfgPath, "windows")
	mgr.Home = dir
	mgr.StartupDir = dir
	mgr.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "schtasks" && len(args) > 0 && args[0] == "/Query" {
			return "", errors.New("task not found")
		}
		return "", nil
	}

	proposals := proposeRepairs(mgr, cfgPath)
	if runtime.GOOS == "windows" {
		if len(proposals) != 1 || proposals[0].name != "service registration" {
			t.Fatalf("Windows must not propose chmod based on synthetic mode bits: %+v", proposals)
		}
	} else {
		if len(proposals) != 2 {
			t.Fatalf("expected 2 proposals (registration + permissions), got %d", len(proposals))
		}
		if err := proposals[1].apply(); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("permission repair did not take: %o", st.Mode().Perm())
		}
	}
	// The credential file must be untouched by repair.
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil || cfg.Token != "t" || cfg.AgentID != "a" {
		t.Fatalf("repair must never reset identity or credentials: %+v %v", cfg, err)
	}
}

// TestWindowsServiceStateFallback pins the Startup-shortcut + process
// detection on Windows, where schtasks is often refused.
func TestWindowsServiceStateFallback(t *testing.T) {
	dir := t.TempDir()
	mgr := service.NewWithOS("clanker-guard-agent.exe", filepath.Join(dir, "agent.json"), "windows")
	mgr.Home = dir
	mgr.StartupDir = dir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Task creation was refused. A scan shares the executable name with watch.
	if err := os.WriteFile(filepath.Join(dir, service.Name+".cmd"), []byte("@echo off"), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "schtasks" {
			return "", errors.New("Access is denied.")
		}
		if name == "tasklist" {
			return "clanker-guard-agent.exe 4820 Console 1 12,345 K", nil
		}
		return "", nil
	}
	st := mgr.Current(context.Background())
	if !st.Installed || !st.Enabled {
		t.Fatalf("the Startup shortcut fallback must count as installed: %+v", st)
	}
	if st.Running {
		t.Fatalf("a scan or status process is not a watcher: %+v", st)
	}
	ctx := context.Background()
	unlock, err := agent.LockConfig(ctx, mgr.ConfigPath, "watch", 0)
	if err != nil {
		t.Fatal(err)
	}
	running := mgr.Current(ctx)
	unlock()
	if !running.Running {
		t.Fatalf("live watcher missed: %+v", running)
	}
	if st := mgr.Current(ctx); st.Running {
		t.Fatalf("orphaned lock file counted as live: %+v", st)
	}
}

// On Windows a stopped watcher can leave a recent heartbeat behind.
// Elsewhere, preserve the heartbeat fallback when service detection is unavailable.
func TestHealthUsesHeartbeatAsLiveness(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := agent.SaveConfig(cfgPath, agent.Config{Server: "https://s", AgentID: "a", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := agent.RecordHeartbeatAt(cfgPath, agent.Heartbeat{At: time.Now().UTC(), Host: "h", AgentID: "a", Server: "https://s"}); err != nil {
		t.Fatal(err)
	}
	st, err := statusForConfig(agent.Config{Server: "https://s", AgentID: "a", Token: "t"}, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if st.Service.Running || st.ExitCode != agent.ExitStopped {
			t.Fatalf("a cached heartbeat must not stand in for the watcher: %+v", st)
		}
		return
	}
	if st.Overall != "healthy" {
		t.Fatalf("a fresh heartbeat must read healthy even without service detection, got %q", st.Overall)
	}
}

func TestWindowsWatcherIsScopedToEnrollment(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	config := filepath.Join(dir, "agent.json")
	mgr := service.NewWithOS("clanker-guard-agent.exe", config, "windows")
	mgr.StartupDir = dir
	mgr.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name != "schtasks" {
			t.Fatalf("unexpected process enumeration: %s", name)
		}
		return "clanker-guard-agent Running", nil
	}
	for _, spec := range []struct{ config, purpose string }{
		{config, "delivery"}, {filepath.Join(dir, "other.json"), "watch"},
	} {
		unlock, err := agent.LockConfig(ctx, spec.config, spec.purpose, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
	}
	if st := mgr.Current(ctx); !st.Installed || st.Running {
		t.Fatalf("wrong watcher identified: %+v", st)
	}
	if _, err := os.Stat(config + ".watch.lock"); !os.IsNotExist(err) {
		t.Fatalf("status should not create a lock file: %v", err)
	}
	if err := os.WriteFile(config+".watch.lock", []byte("invalid lock database"), 0600); err != nil {
		t.Fatal(err)
	}
	if st := mgr.Current(ctx); st.Running || !strings.Contains(st.Detail, "unavailable") {
		t.Fatalf("failed probe reported as live: %+v", st)
	}
}

// A real status command reads the lock from a process other than the watcher.
func TestWatcherProbeAcrossProcesses(t *testing.T) {
	const key = "CLANKER_TEST_WATCH_LOCK"
	if config := os.Getenv(key); config != "" {
		running, err := agent.WatcherRunning(context.Background(), config)
		if err != nil || !running {
			t.Fatalf("watcher in parent process missed: running=%v err=%v", running, err)
		}
		return
	}
	config := filepath.Join(t.TempDir(), "agent #1.json")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	unlock, err := agent.LockConfig(ctx, config, "watch", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatcherProbeAcrossProcesses$")
	cmd.Env = append(os.Environ(), key+"="+config)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("watcher probe: %v\n%s", err, out)
	}
}

func TestDuplicateProcessFinderIgnoresProcMagicAndOneShotCommands(t *testing.T) {
	proc := t.TempDir()
	writeProc := func(name string, args ...string) {
		dir := filepath.Join(proc, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		raw := ""
		for _, a := range args {
			raw += a + "\x00"
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Watcher belonging to another PID: the only real match.
	writeProc("101", "cgagent", "watch", "--config", "/root/.config/clanker-guard/agent.json")
	// Current process, procfs magic entries, one-shot commands.
	writeProc("100", "cgagent", "watch")
	writeProc("self", "cgagent", "watch")
	writeProc("thread-self", "cgagent", "watch")
	writeProc("102", "cgagent", "health")
	writeProc("103", "cgagent", "scan", "--local")
	writeProc("104", "cgagent", "watch", "--once")
	writeProc("105", "cgagent", "sync")
	writeProc("106", "clanker-guard-agent", "status")

	if got := otherAgentWatcherProcesses(proc, 100, ""); got != 1 {
		t.Fatalf("duplicate watcher count = %d, want 1", got)
	}
	// A genuinely second long-lived watcher is detected.
	writeProc("107", "/usr/local/bin/clanker-guard-agent", "watch", "--config", "/root/.config/clanker-guard/agent.json")
	if got := otherAgentWatcherProcesses(proc, 100, ""); got != 2 {
		t.Fatalf("duplicate watcher count = %d, want 2", got)
	}
}
