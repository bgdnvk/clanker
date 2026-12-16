//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// removeUninstallCache clears the cache directory. Windows refuses to delete
// a running executable, and the default install puts the exe inside the cache
// directory, so the subtree holding the exe is skipped here and removed by the
// deferred cleanup instead — otherwise RemoveAll fails halfway through with a
// confusing "Access is denied" for a file that is this very process.
func removeUninstallCache(cacheDir, exePath string) error {
	binDir := filepath.Dir(exePath)
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		p := filepath.Join(cacheDir, e.Name())
		if p == binDir {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}

// scheduleSelfDelete spawns a detached cmd.exe that waits for this process to
// exit, deletes the (by then unlocked) executable, and removes the directories
// it sat in if they are empty. The cleanup must run from another binary:
// Windows does not allow a process to delete its own image.
func scheduleSelfDelete(exePath string) error {
	if exePath == "" {
		return fmt.Errorf("executable path unknown")
	}
	binDir := filepath.Dir(exePath)
	parent := filepath.Dir(binDir)
	// ping provides the ~2s pause that lets this process exit; rmdir only
	// removes empty directories, so a custom layout is left untouched.
	script := fmt.Sprintf(
		`ping 127.0.0.1 -n 3 >nul & del /f /q "%s\cgagent.cmd" & del /f /q "%s" & rmdir "%s" & rmdir "%s"`,
		binDir, exePath, binDir, parent)
	cmd := exec.Command("cmd.exe", "/d", "/s", "/c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x00000008 /* DETACHED_PROCESS */ | syscall.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// The helper must outlive this process; releasing the handle is enough.
	return cmd.Process.Release()
}
