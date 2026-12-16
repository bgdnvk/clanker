//go:build windows

package agent

import (
	"os/exec"
	"time"
)

// stopRunningAgent terminates any running clanker-guard-agent processes other
// than the caller. The swap helper runs from the staged file, so its own
// process name never matches. Without this the watcher (the background
// service/task instance) keeps the old binary locked and the rename can never
// succeed.
func stopRunningAgent() {
	_ = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-Process clanker-guard-agent -ErrorAction SilentlyContinue | Stop-Process -Force").Run()
	// Give the OS a moment to release the file handle.
	time.Sleep(700 * time.Millisecond)
}
