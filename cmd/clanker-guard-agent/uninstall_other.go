//go:build !windows

package main

import "os"

// removeUninstallCache clears the cache directory. Unix unlinks a running
// binary without complaint, so a plain RemoveAll covers everything.
func removeUninstallCache(cacheDir, exePath string) error {
	return os.RemoveAll(cacheDir)
}

// scheduleSelfDelete removes the executable directly: it is not locked.
func scheduleSelfDelete(exePath string) error {
	return os.Remove(exePath)
}
