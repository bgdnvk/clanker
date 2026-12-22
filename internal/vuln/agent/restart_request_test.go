package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRestartRequestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if _, ok := ConsumeRestartRequest(path); ok {
		t.Fatal("a missing marker must not request a restart")
	}
	target := "/usr/local/bin/clanker-guard-agent"
	if err := RequestWatcherRestart(path, target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(restartRequestPath(path)); err != nil {
		t.Fatalf("restart marker not written: %v", err)
	}
	got, ok := ConsumeRestartRequest(path)
	if !ok || got != target {
		t.Fatalf("consumed marker = %q, %v; want %q, true", got, ok, target)
	}
	if _, ok := ConsumeRestartRequest(path); ok {
		t.Fatal("marker was consumed twice")
	}
	if err := RequestWatcherRestart(path, target); err != nil {
		t.Fatal(err)
	}
	ClearRestartRequest(path)
	if _, err := os.Stat(restartRequestPath(path)); !os.IsNotExist(err) {
		t.Fatalf("ClearRestartRequest left marker behind: %v", err)
	}
}

func TestLockConfigWaitsForPreviousWatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	unlock, err := LockConfig(context.Background(), path, "watch", 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		unlock()
	}()
	start := time.Now()
	unlock2, err := LockConfig(context.Background(), path, "watch", 3000)
	if err != nil {
		t.Fatalf("waited lock did not acquire after release: %v", err)
	}
	defer unlock2()
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("waited lock acquired too early (%s); did not wait for holder", elapsed)
	}
}
