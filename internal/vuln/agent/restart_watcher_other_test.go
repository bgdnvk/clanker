//go:build !windows

package agent

import "testing"

func TestWatcherRestartWaitsForPreviousLock(t *testing.T) {
	cmd := newWatcherCommand("/usr/local/bin/clanker-guard-agent", "/etc/clanker-guard/agent.json")
	want := []string{"/usr/local/bin/clanker-guard-agent", "watch", "--config", "/etc/clanker-guard/agent.json", "--lock-wait=" + WatcherRestartLockWait}
	if len(cmd.Args) != len(want) {
		t.Fatalf("argv = %q, want %q", cmd.Args, want)
	}
	for i := range want {
		if cmd.Args[i] != want[i] {
			t.Fatalf("argv[%d] = %q, want %q", i, cmd.Args[i], want[i])
		}
	}
}
