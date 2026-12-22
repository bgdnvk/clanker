// Package service installs the agent as a background service so an enrolled
// endpoint stays reachable without the operator editing unit files.
//
// The agent intentionally ships no service by default when it is only scanning
// locally; the installer asks for one when the endpoint is enrolled in a
// dashboard. Everything here is idempotent and reversible: `uninstall` removes
// exactly what `install` wrote.
package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
)

// Name is the unit/label/task name used everywhere.
const Name = "clanker-guard-agent"

// ErrUnsupported means this platform has no supervisor this package knows how to
// drive; the caller should tell the operator how to run `watch` themselves.
var ErrUnsupported = errors.New("this platform has no supported service manager")

// Runner runs an external command. Injected so tests can assert the exact
// invocation without touching the host's service manager.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// Manager installs, removes and reports on the agent service.
type Manager struct {
	// ExePath is the agent binary the service should run.
	ExePath string
	// ConfigPath is the enrollment file passed to `watch --config`.
	ConfigPath string
	// Home overrides the user's home directory (tests).
	Home string
	// StartupDir overrides the Windows Startup folder (tests).
	StartupDir string
	// StartWatcher launches the agent's watch command detached from this process. It is
	// injected so the Windows fallback can be tested without spawning a real watcher, and
	// so a platform's way of starting a background process stays out of the service logic.
	StartWatcher func(exePath, configPath string) error
	// StopWatcher terminates the watcher for ConfigPath. On Windows the watcher runs
	// under a headless conhost so Task Scheduler's /End only stops the console host;
	// the watcher itself must be terminated explicitly.
	StopWatcher func(configPath string) error
	// Run executes service-manager commands (tests).
	Run Runner
	// WatcherStartTimeout bounds how long Install waits for a freshly started
	// Windows scheduled task to acquire the watcher lock before reporting
	// status. Zero disables the wait (tests using fake runners).
	WatcherStartTimeout time.Duration

	goos string
	// systemdSystem selects a system-wide systemd unit. Root installations
	// (for example `su -` on a server with no root user manager) need this:
	// `systemctl --user` is unavailable in that session, which previously left
	// the endpoint installed without a running service.
	systemdSystem bool
	// systemUnitDir overrides /etc/systemd/system for tests.
	systemUnitDir string
}

// NewWithOS returns a manager for a specific platform (tests and embedded
// use); New is the production constructor for this platform.
func NewWithOS(exePath, configPath, goos string) *Manager {
	m := New(exePath, configPath)
	m.goos = goos
	return m
}

// New returns a manager for this platform.
func New(exePath, configPath string) *Manager {
	return &Manager{
		ExePath:             exePath,
		ConfigPath:          configPath,
		Run:                 execRunner,
		StartWatcher:        startWatcherDetached,
		StopWatcher:         stopWatcherForConfig,
		WatcherStartTimeout: 2 * time.Second,
		goos:                runtime.GOOS,
		systemdSystem:       runtime.GOOS == "linux" && os.Geteuid() == 0,
	}
}

func execRunner(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- callers pass fixed service-manager commands and arguments; no shell interpolation
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("%s: %w (%s)", name, err, text)
		}
		return text, fmt.Errorf("%s: %w", name, err)
	}
	return text, nil
}

func (m *Manager) home() (string, error) {
	if m.Home != "" {
		return m.Home, nil
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h, nil
	}
	return "", errors.New("cannot determine the home directory")
}

// Status describes the installed service.
type Status struct {
	Platform  string `json:"platform"`
	Installed bool   `json:"installed"`
	Enabled   bool   `json:"enabled"`
	Running   bool   `json:"running"`
	Path      string `json:"path,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Install writes the platform definition and starts it. It reports what it did so
// the installer can print a truthful summary.
func (m *Manager) Install(ctx context.Context) (Status, error) {
	switch m.goos {
	case "linux":
		return m.installSystemdUser(ctx)
	case "darwin":
		return m.installLaunchd(ctx)
	case "windows":
		return m.installScheduledTask(ctx)
	default:
		return Status{Platform: m.goos}, ErrUnsupported
	}
}

// Uninstall stops the service and removes what Install wrote.
func (m *Manager) Uninstall(ctx context.Context) (Status, error) {
	switch m.goos {
	case "linux":
		return m.uninstallSystemdUser(ctx)
	case "darwin":
		return m.uninstallLaunchd(ctx)
	case "windows":
		return m.uninstallScheduledTask(ctx)
	default:
		return Status{Platform: m.goos}, ErrUnsupported
	}
}

// Start, Stop and Restart drive the installed service. They are no-ops with
// ErrUnsupported on platforms this package does not manage.
func (m *Manager) Start(ctx context.Context) error {
	switch m.goos {
	case "linux":
		_, err := m.systemctl(ctx, "start", Name+".service")
		return err
	case "darwin":
		plist, err := m.launchdPlistPath()
		if err != nil {
			return err
		}
		_, err = m.Run(ctx, "launchctl", "bootstrap", fmt.Sprintf("gui/%d", os.Getuid()), plist)
		return err
	case "windows":
		if _, err := m.Run(ctx, "schtasks", "/Run", "/TN", Name); err != nil {
			// The task may have been refused at install time and replaced by the
			// Startup shortcut fallback. Restarting an updated binary must work
			// on that path too.
			if path := m.startupPath(); path != "" {
				if _, statErr := os.Stat(path); statErr == nil && m.StartWatcher != nil {
					return m.StartWatcher(m.ExePath, m.ConfigPath)
				}
			}
			return err
		}
		return nil
	default:
		return ErrUnsupported
	}
}

func (m *Manager) Stop(ctx context.Context) error {
	switch m.goos {
	case "linux":
		_, err := m.systemctl(ctx, "stop", Name+".service")
		return err
	case "darwin":
		plist, err := m.launchdPlistPath()
		if err != nil {
			return err
		}
		_, err = m.Run(ctx, "launchctl", "bootout", fmt.Sprintf("gui/%d", os.Getuid()), plist)
		return err
	case "windows":
		_, endErr := m.Run(ctx, "schtasks", "/End", "/TN", Name)
		if m.StopWatcher != nil && m.ConfigPath != "" {
			if werr := m.StopWatcher(m.ConfigPath); werr != nil && endErr == nil {
				return werr
			}
		}
		if m.ConfigPath != "" {
			if werr := m.waitWatcherStopped(ctx); werr != nil {
				return werr
			}
		}
		return endErr
	default:
		return ErrUnsupported
	}
}

// waitWatcherStopped waits for the watcher lock to be released after Stop, so a
// following Start cannot race the old watcher and fail to acquire the lock.
func (m *Manager) waitWatcherStopped(ctx context.Context) error {
	timeout := m.WatcherStartTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		running, err := agent.WatcherRunning(ctx, m.ConfigPath)
		if err == nil && !running {
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("watcher state unavailable after stop: %w", err)
			}
			return errors.New("watcher is still running after stop")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (m *Manager) Restart(ctx context.Context) error {
	switch m.goos {
	case "linux":
		_, err := m.systemctl(ctx, "restart", Name+".service")
		return err
	default:
		// launchd and schtasks have no restart verb; stop then start is equivalent.
		// Stop can report "not running"/"not loaded" when the service is already
		// stopped; that must not prevent starting the freshly updated binary.
		stopErr := m.Stop(ctx)
		if err := m.Start(ctx); err != nil {
			return err
		}
		if stopErr != nil && !errors.Is(stopErr, ErrUnsupported) {
			if running, err := agent.WatcherRunning(ctx, m.ConfigPath); err == nil && running {
				return stopErr
			}
		}
		return nil
	}
}

// Current reports the installed state without changing anything.
func (m *Manager) Current(ctx context.Context) Status {
	switch m.goos {
	case "linux":
		return m.systemdStatus(ctx)
	case "darwin":
		return m.launchdStatus(ctx)
	case "windows":
		return m.taskStatus(ctx)
	default:
		return Status{Platform: m.goos}
	}
}

// ---------------------------------------------------------------- systemd ---

func (m *Manager) systemdUnitPath() (string, error) {
	if m.systemdSystem {
		dir := m.systemUnitDir
		if dir == "" {
			dir = "/etc/systemd/system"
		}
		return filepath.Join(dir, Name+".service"), nil
	}
	home, err := m.home()
	if err != nil {
		return "", err
	}
	// Prefer XDG_CONFIG_HOME when it is set, the same rule systemd uses.
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "systemd", "user", Name+".service"), nil
}

// systemctl invokes the service manager for this installation: the system
// manager when running as root, or the per-user manager otherwise.
func (m *Manager) systemctl(ctx context.Context, args ...string) (string, error) {
	if m.systemdSystem {
		return m.Run(ctx, "systemctl", args...)
	}
	full := append([]string{"--user"}, args...)
	return m.Run(ctx, "systemctl", full...)
}

// SystemdUnit is the unit content. Exported for tests and for operators who want
// to see exactly what gets written.
func (m *Manager) SystemdUnit() string {
	wantedBy := "default.target"
	if m.systemdSystem {
		wantedBy = "multi-user.target"
	}
	return fmt.Sprintf(`[Unit]
Description=Clanker Guard endpoint agent
Documentation=https://github.com/derekzacharias/clanker-guard-agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s watch --config %s
Restart=always
RestartSec=10
Nice=10

[Install]
WantedBy=%s
`, m.ExePath, m.ConfigPath, wantedBy)
}

func (m *Manager) installSystemdUser(ctx context.Context) (Status, error) {
	unitPath, err := m.systemdUnitPath()
	if err != nil {
		return Status{Platform: m.goos}, err
	}
	if _, err := m.systemctl(ctx, "show-environment"); err != nil {
		// No manager (containers, minimal images). Say so instead of writing a
		// unit nothing will ever load.
		kind := "systemctl --user"
		if m.systemdSystem {
			kind = "systemctl"
		}
		return Status{Platform: m.goos}, fmt.Errorf("%w: %s is not available: %v", ErrUnsupported, kind, err)
	}
	dirMode := os.FileMode(0o700)
	fileMode := os.FileMode(0o600)
	if m.systemdSystem {
		dirMode, fileMode = 0o755, 0o644
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), dirMode); err != nil {
		return Status{Platform: m.goos}, fmt.Errorf("create %s: %w", filepath.Dir(unitPath), err)
	}
	if err := os.WriteFile(unitPath, []byte(m.SystemdUnit()), fileMode); err != nil {
		return Status{Platform: m.goos}, err
	}
	if _, err := m.systemctl(ctx, "daemon-reload"); err != nil {
		return Status{Platform: m.goos, Path: unitPath}, err
	}
	if _, err := m.systemctl(ctx, "enable", "--now", Name+".service"); err != nil {
		return Status{Platform: m.goos, Path: unitPath}, err
	}
	// `enable --now` is a no-op for a unit that is already running, so an upgraded binary would keep
	// sitting on disk while the old build held the connection. Restart explicitly: an install over an
	// existing install must take effect, which is exactly what an agent upgrade is.
	if _, err := m.systemctl(ctx, "restart", Name+".service"); err != nil {
		return Status{Platform: m.goos, Path: unitPath, Installed: true, Enabled: true,
			Detail: "installed, but the restart failed: " + shortErr(err)}, err
	}
	// Without lingering a user unit stops when the last session closes, which is
	// the exact "it went offline" complaint this is here to prevent. A system
	// unit (root) does not need lingering. Not fatal: some systems disallow it.
	detail := ""
	if !m.systemdSystem {
		if u, err := user.Current(); err == nil {
			if _, err := m.Run(ctx, "loginctl", "enable-linger", u.Username); err != nil {
				detail = "warning: loginctl enable-linger failed; the service stops when you log out"
			}
		}
	}
	st := m.systemdStatus(ctx)
	st.Detail = detail
	return st, nil
}

func (m *Manager) uninstallSystemdUser(ctx context.Context) (Status, error) {
	unitPath, err := m.systemdUnitPath()
	if err != nil {
		return Status{Platform: m.goos}, err
	}
	_, _ = m.systemctl(ctx, "disable", "--now", Name+".service")
	if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Status{Platform: m.goos, Path: unitPath}, err
	}
	_, _ = m.systemctl(ctx, "daemon-reload")
	return Status{Platform: m.goos, Path: unitPath, Installed: false}, nil
}

func (m *Manager) systemdStatus(ctx context.Context) Status {
	unitPath, err := m.systemdUnitPath()
	if err != nil {
		return Status{Platform: m.goos}
	}
	st := Status{Platform: m.goos, Path: unitPath}
	if _, err := os.Stat(unitPath); err == nil {
		st.Installed = true
	}
	if out, err := m.systemctl(ctx, "is-enabled", Name+".service"); err == nil {
		st.Enabled = strings.TrimSpace(out) == "enabled"
	}
	if out, err := m.systemctl(ctx, "is-active", Name+".service"); err == nil {
		st.Running = strings.TrimSpace(out) == "active"
	}
	return st
}

// ----------------------------------------------------------------- launchd ---

func (m *Manager) launchdPlistPath() (string, error) {
	home, err := m.home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", "com.clanker.guard-agent.plist"), nil
}

// LaunchdPlist is the property list written on macOS.
func (m *Manager) LaunchdPlist(logPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.clanker.guard-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>watch</string>
    <string>--config</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, m.ExePath, m.ConfigPath, logPath, logPath)
}

func (m *Manager) installLaunchd(ctx context.Context) (Status, error) {
	plist, err := m.launchdPlistPath()
	if err != nil {
		return Status{Platform: m.goos}, err
	}
	home, _ := m.home()
	logPath := filepath.Join(home, "Library", "Logs", "clanker-guard-agent.log")
	if err := os.MkdirAll(filepath.Dir(plist), 0o700); err != nil {
		return Status{Platform: m.goos}, err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return Status{Platform: m.goos}, err
	}
	if err := os.WriteFile(plist, []byte(m.LaunchdPlist(logPath)), 0o600); err != nil {
		return Status{Platform: m.goos}, err
	}
	// Reload so a changed plist takes effect; ignore the "not loaded" error.
	_, _ = m.Run(ctx, "launchctl", "bootout", fmt.Sprintf("gui/%d", os.Getuid()), plist)
	if _, err := m.Run(ctx, "launchctl", "bootstrap", fmt.Sprintf("gui/%d", os.Getuid()), plist); err != nil {
		if _, legacyErr := m.Run(ctx, "launchctl", "load", "-w", plist); legacyErr != nil {
			return Status{Platform: m.goos, Path: plist}, err
		}
	}
	return m.launchdStatus(ctx), nil
}

func (m *Manager) uninstallLaunchd(ctx context.Context) (Status, error) {
	plist, err := m.launchdPlistPath()
	if err != nil {
		return Status{Platform: m.goos}, err
	}
	_, _ = m.Run(ctx, "launchctl", "bootout", fmt.Sprintf("gui/%d", os.Getuid()), plist)
	_, _ = m.Run(ctx, "launchctl", "unload", "-w", plist)
	if err := os.Remove(plist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Status{Platform: m.goos, Path: plist}, err
	}
	return Status{Platform: m.goos, Path: plist}, nil
}

func (m *Manager) launchdStatus(ctx context.Context) Status {
	plist, err := m.launchdPlistPath()
	if err != nil {
		return Status{Platform: m.goos}
	}
	st := Status{Platform: m.goos, Path: plist}
	if _, err := os.Stat(plist); err == nil {
		st.Installed = true
		st.Enabled = true
	}
	if out, err := m.Run(ctx, "launchctl", "print", fmt.Sprintf("gui/%d/com.clanker.guard-agent", os.Getuid())); err == nil {
		st.Running = strings.Contains(out, "state = running")
	}
	return st
}

// ---------------------------------------------------------------- windows ---

// windowsHeadlessConhost returns the console host used to launch the watcher with no
// visible window. On Windows 11 the default terminal (Windows Terminal) hosts a console
// executable started by Task Scheduler in a visible terminal window; GetConsoleWindow and
// ShowWindow cannot hide that window. Running the watcher under `conhost.exe --headless`
// gives it and its child commands a hidden console instead of a terminal window.
func windowsHeadlessConhost() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", "conhost.exe")
		if info, err := os.Stat(p); err == nil && !info.IsDir() { // #nosec G703 -- SystemRoot is a trusted Windows system environment variable and conhost.exe is the OS console host
			return p
		}
	}
	return "conhost.exe"
}

func (m *Manager) installScheduledTask(ctx context.Context) (Status, error) {
	// A logon task, not a Windows service: no binary in C:\Windows, and it stops when the
	// user logs out for good (which is when the endpoint is unreachable anyway).
	// conhost --headless keeps the watcher out of a visible Windows Terminal window.
	taskCommand := fmt.Sprintf(`"%s" --headless "%s" watch --config "%s" --lock-wait=%s`,
		windowsHeadlessConhost(), m.ExePath, m.ConfigPath, agent.WatcherRestartLockWait)
	if _, err := m.Run(ctx, "schtasks", "/Create", "/F", "/SC", "ONLOGON", "/TN", Name,
		"/TR", taskCommand); err != nil {
		// Task creation is refused on some managed machines ("Access is denied"). A per-user
		// Startup shortcut reaches the same outcome with no privileges at all, so the endpoint
		// still comes back after a logon instead of silently staying offline.
		if startupErr := m.installStartupShortcut(); startupErr == nil {
			// Starting it now matters as much as installing it: an endpoint that is reachable
			// today should show online today, not after the next logon. The watcher is started
			// detached with no console window, so the installer leaves no terminal behind —
			// `cmd /c start` gave the watcher its own console, which stayed on screen forever
			// and piled up with every retry.
			detail := "installed as a Startup shortcut; the scheduled task was refused (" + shortErr(err) + ")"
			// Stop a previous watcher so the new binary takes over the lock
			// immediately; otherwise the replacement would wait 45s and exit
			// while the old build kept running.
			if m.StopWatcher != nil && m.ConfigPath != "" {
				_ = m.StopWatcher(m.ConfigPath)
				if m.WatcherStartTimeout > 0 {
					_ = m.waitWatcherStopped(ctx)
				}
			}
			running := false
			if m.StartWatcher != nil {
				if werr := m.StartWatcher(m.ExePath, m.ConfigPath); werr != nil {
					detail += "; the watcher did not start (" + shortErr(werr) + ")"
				} else {
					running = true
					detail = "installed as a Startup shortcut and started; the scheduled task was refused (" + shortErr(err) + ")"
				}
			}
			return Status{Platform: m.goos, Installed: true, Enabled: true, Running: running,
				Path: m.startupPath(), Detail: detail}, nil
		}
		return Status{Platform: m.goos}, err
	}
	// Stop an old task/watcher first so installing over an existing install
	// starts the new binary instead of racing the old watcher for its lock.
	_, _ = m.Run(ctx, "schtasks", "/End", "/TN", Name)
	if m.StopWatcher != nil && m.ConfigPath != "" {
		_ = m.StopWatcher(m.ConfigPath)
		if m.WatcherStartTimeout > 0 {
			_ = m.waitWatcherStopped(ctx)
		}
	}
	_, _ = m.Run(ctx, "schtasks", "/Run", "/TN", Name)
	// schtasks /Run returns before the watcher process has opened its lock.
	// Status reads the lock as the Windows liveness signal, so wait briefly for
	// it instead of reporting "installed but stopped" right after a successful
	// install.
	if m.WatcherStartTimeout > 0 {
		deadline := time.Now().Add(m.WatcherStartTimeout)
		for {
			st := m.taskStatus(ctx)
			if st.Running || time.Now().After(deadline) {
				return st, nil
			}
			select {
			case <-ctx.Done():
				return st, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	return m.taskStatus(ctx), nil
}

func (m *Manager) uninstallScheduledTask(ctx context.Context) (Status, error) {
	_, _ = m.Run(ctx, "schtasks", "/End", "/TN", Name)
	_, _ = m.Run(ctx, "schtasks", "/Delete", "/F", "/TN", Name)
	if m.StopWatcher != nil && m.ConfigPath != "" {
		_ = m.StopWatcher(m.ConfigPath)
	}
	// Remove the Startup shortcut too, when that was the mechanism that got installed.
	_ = os.Remove(m.startupPath())
	return Status{Platform: m.goos}, nil
}

// startupPath is the per-user Startup folder entry that replaces a refused task.
func (m *Manager) startupPath() string {
	dir := m.StartupDir
	if dir == "" {
		cfg, err := os.UserConfigDir() // %AppData% on Windows
		if err != nil {
			return ""
		}
		dir = filepath.Join(cfg, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	}
	return filepath.Join(dir, Name+".cmd")
}

// installStartupShortcut writes a .cmd that launches the watcher at logon.
//
// No privileges, no Task Scheduler, no policy change: the Start Menu's Startup folder is
// per-user by design. The file is a plain script the operator can read.
func (m *Manager) installStartupShortcut() error {
	path := m.startupPath()
	if path == "" {
		return errors.New("cannot resolve the Startup folder")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	content := fmt.Sprintf("@echo off\r\nstart \"\" \"%s\" --headless \"%s\" watch --config \"%s\" --lock-wait=%s\r\n",
		windowsHeadlessConhost(), m.ExePath, m.ConfigPath, agent.WatcherRestartLockWait)
	return os.WriteFile(path, []byte(content), 0o600)
}

// shortErr keeps the service detail line readable.
func shortErr(err error) string {
	s := strings.TrimSpace(err.Error())
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return strings.ReplaceAll(s, "\n", " ")
}

func (m *Manager) taskStatus(ctx context.Context) Status {
	st := Status{Platform: m.goos}
	_, err := m.Run(ctx, "schtasks", "/Query", "/TN", Name)
	if err == nil {
		st.Installed = true
		st.Enabled = true
	}
	// The scheduled task is refused on some managed machines and the
	// installer falls back to a Startup shortcut. Status must reflect the
	// fallback too, or a running endpoint reads as "not installed".
	if !st.Installed {
		if path := m.startupPath(); path != "" {
			if _, serr := os.Stat(path); serr == nil {
				st.Installed = true
				st.Enabled = true
				st.Path = path
				st.Detail = "installed as a Startup shortcut (the scheduled task was refused)"
			}
		}
	}
	// Task registration says nothing about liveness. An agent named by
	// tasklist could be a scan or the status command itself.
	running, probeErr := agent.WatcherRunning(ctx, m.ConfigPath)
	st.Running = running
	if probeErr != nil {
		st.Detail = strings.TrimSpace(st.Detail + " watcher state unavailable: " + probeErr.Error())
	}
	return st
}
