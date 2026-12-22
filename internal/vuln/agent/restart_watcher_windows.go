//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// windowsHeadlessConhost returns the console host used to run the watcher
// without a visible Windows Terminal window.
func windowsHeadlessConhost() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", "conhost.exe")
		if info, err := os.Stat(p); err == nil && !info.IsDir() { // #nosec G703 -- SystemRoot is a trusted Windows system environment variable and conhost.exe is the OS console host
			return p
		}
	}
	return "conhost.exe"
}

func newWatcherCommand(exePath, configPath string) *exec.Cmd {
	return exec.Command(windowsHeadlessConhost(), "--headless", exePath, "watch", "--config", configPath, "--lock-wait="+WatcherRestartLockWait) // #nosec G204 -- exePath is the installed agent binary and configPath its enrollment file; conhost is the Windows system launcher
}

func detachedProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: 0x00000008 /* DETACHED_PROCESS */ | syscall.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
}
