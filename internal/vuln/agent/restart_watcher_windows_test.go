//go:build windows

package agent

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestWatcherRestartUsesHeadlessConhost(t *testing.T) {
	exe := `C:\Users\student\AppData\Local\clanker-guard\bin\clanker-guard-agent.exe`
	cfg := `C:\Users\student\AppData\Roaming\clanker-guard\agent.json`
	cmd := newWatcherCommand(exe, cfg)
	if len(cmd.Args) != 7 {
		t.Fatalf("unexpected argv: %q", cmd.Args)
	}
	if !strings.EqualFold(filepath.Base(cmd.Args[0]), "conhost.exe") {
		t.Fatalf("watcher must launch through conhost.exe, got %q", cmd.Args[0])
	}
	for i, want := range []string{"--headless", exe, "watch", "--config", cfg, "--lock-wait=" + WatcherRestartLockWait} {
		if cmd.Args[i+1] != want {
			t.Fatalf("argv[%d] = %q, want %q (argv=%q)", i+1, cmd.Args[i+1], want, cmd.Args)
		}
	}
}
