//go:build !windows

package agent

import (
	"os/exec"
	"syscall"
)

func newWatcherCommand(exePath, configPath string) *exec.Cmd {
	return exec.Command(exePath, "watch", "--config", configPath, "--lock-wait="+WatcherRestartLockWait) // #nosec G204 -- exePath is the installed agent binary; arguments are fixed
}

func detachedProcAttr() *syscall.SysProcAttr {
	return nil
}
