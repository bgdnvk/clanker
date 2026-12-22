package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// WatcherRestartLockWait is how long a replacement watcher waits for the old
// process to release the per-enrollment watch lock. A watcher may be inside a
// held claim request (up to 30s) when a manual update asks it to hand over, so
// the replacement waits long enough to take over instead of failing with
// "cannot start a second watcher".
const WatcherRestartLockWait = "45s"

// RestartWatcherDetached starts the (possibly just replaced) binary in watch
// mode, detached from the process that performed the update. The updater is
// usually the watcher itself, so the new watcher must not die with it. It waits
// briefly for the previous watcher's lock so an update takes effect without a
// reboot or a second manual start.
func RestartWatcherDetached(exePath, configPath string) error {
	cmd := newWatcherCommand(exePath, configPath)
	cmd.SysProcAttr = detachedProcAttr()
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func restartRequestPath(configPath string) string {
	if configPath == "" {
		configPath = ConfigPath()
	}
	return filepath.Clean(configPath) + ".restart"
}

// RequestWatcherRestart asks a running unmanaged watcher to hand over to the
// binary at exePath as soon as it is not running a task. The target path is
// recorded because after an atomic rename the old process's own executable path
// may point at the deleted inode ("... (deleted)") on Linux. The marker is only
// a handover hint: the replacement clears it after acquiring the watch lock, so
// a stale file can never block startup.
func RequestWatcherRestart(configPath, exePath string) error {
	path := restartRequestPath(configPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(exePath+"\n"), 0o600)
}

// ConsumeRestartRequest reports whether a restart was requested, removes the
// marker so the watcher exits at most once for one request, and returns the
// replacement binary path recorded with the request.
func ConsumeRestartRequest(configPath string) (string, bool) {
	path := restartRequestPath(configPath)
	raw, err := os.ReadFile(path) // #nosec G304 -- restart marker path is derived from the local enrollment config, never request input
	if err != nil {
		return "", false
	}
	_ = os.Remove(path)
	return strings.TrimSpace(string(raw)), true
}

// ClearRestartRequest removes a leftover handover marker when a fresh watcher
// has acquired the lock. An old watcher that crashed after the marker was
// written must not cause the replacement to exit immediately.
func ClearRestartRequest(configPath string) {
	_ = os.Remove(restartRequestPath(configPath))
}
