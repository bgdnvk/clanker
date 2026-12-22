//go:build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
)

// DETACHED_PROCESS is not exported by the syscall package; it is the flag that matters
// here, so it is named instead of passing a bare 0x8.
const detachedProcess = 0x00000008

// startWatcherDetached launches `watch` with no visible console window.
//
// Starting the watcher directly (or through `cmd /c start`) left a visible terminal window
// running the watcher, and every retry added another one. On Windows 11 the default terminal
// is Windows Terminal, which shows Task Scheduler launches too. Running the watcher under
// `conhost.exe --headless` gives it and its child commands a hidden console; DETACHED_PROCESS
// and CREATE_NEW_PROCESS_GROUP keep it independent of the installer's console, so closing
// that terminal cannot take the endpoint offline. The child outlives this process, so it is
// deliberately not tied to a context.
func startWatcherDetached(exePath, configPath string) error {
	// Launch through conhost --headless so the watcher and every child process it runs
	// (PowerShell inventory, scanners) share a hidden console rather than a visible
	// Windows Terminal window.
	cmd := exec.Command(windowsHeadlessConhost(), "--headless", exePath, "watch", "--config", configPath, "--lock-wait="+agent.WatcherRestartLockWait) // #nosec G204 -- exePath is the installed agent binary and configPath its enrollment file; conhost is the Windows system launcher
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: detachedProcess | syscall.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// stopWatcherForConfig kills the watcher process for this enrollment. The task
// action is a headless conhost host, and Task Scheduler's /End stops only that
// host, leaving the agent child running. Matching on the watch command and the
// exact config path avoids killing scans, status commands, or other enrolments.
func stopWatcherForConfig(configPath string) error {
	script := `$target = $env:CLANKER_STOP_CONFIG; ` +
		`Get-CimInstance Win32_Process -Filter "Name='clanker-guard-agent.exe'" | ` +
		`Where-Object { $_.CommandLine -and $_.CommandLine -match '(?i)(^|\s)watch(\s|$)' -and $_.CommandLine.Contains($target) } | ` +
		`ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script) // #nosec G204 -- fixed PowerShell command; the config path is passed through the environment
	cmd.Env = append(os.Environ(), "CLANKER_STOP_CONFIG="+configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("stop watcher: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
