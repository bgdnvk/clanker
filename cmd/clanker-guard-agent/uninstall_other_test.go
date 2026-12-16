//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveUninstallCacheRemovesEverything(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	exe := filepath.Join(dir, "elsewhere", "agent")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(cache, "intel.db")
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeUninstallCache(cache, exe); err != nil {
		t.Fatalf("removeUninstallCache: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("cache content still present: %v", err)
	}
}

func TestScheduleSelfDeleteRemovesTheBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "agent")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := scheduleSelfDelete(exe); err != nil {
		t.Fatalf("scheduleSelfDelete: %v", err)
	}
	if _, err := os.Stat(exe); !os.IsNotExist(err) {
		t.Fatalf("binary still present: %v", err)
	}
}
