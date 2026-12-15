package main

import (
	"context"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

func TestForegroundScanDeadline(t *testing.T) {
	original := scanRun
	defer func() { scanRun = original }()
	args := []string{"--local", "--no-report", "--quiet"}
	t.Run("completed", func(t *testing.T) {
		var bounded bool
		scanRun = func(ctx context.Context, _ scan.Options) (scan.Result, error) {
			d, ok := ctx.Deadline()
			bounded = ok && time.Until(d) > 0 && time.Until(d) <= maxTaskDuration
			return scan.Result{ExitCode: 2}, nil
		}
		if got := cmdScan(args); got != 2 || !bounded {
			t.Fatalf("bounded=%v, exit=%d", bounded, got)
		}
	})
	t.Run("cancelled success is not a completed assessment", func(t *testing.T) {
		observed := make(chan error, 1)
		scanRun = func(ctx context.Context, _ scan.Options) (scan.Result, error) {
			<-ctx.Done()
			observed <- ctx.Err()
			return scan.Result{}, nil
		}
		if got := boundedScan(args, 30*time.Millisecond, time.Second); got != 4 {
			t.Fatalf("timed out with exit=%d", got)
		}
		select {
		case err := <-observed:
			if err != context.DeadlineExceeded {
				t.Fatalf("scan cancelled with %v", err)
			}
		default:
			t.Fatal("collector missed cancellation")
		}
	})
	t.Run("collector ignores cancellation", func(t *testing.T) {
		release, returned := make(chan struct{}), make(chan struct{})
		scanRun = func(context.Context, scan.Options) (scan.Result, error) {
			defer close(returned)
			<-release
			return scan.Result{}, nil
		}
		watchdog := time.AfterFunc(3*time.Second, func() { close(release) })
		got := boundedScan(args, 50*time.Millisecond, 20*time.Millisecond)
		if !watchdog.Stop() {
			t.Fatal("an unresponsive collector blocked CLI exit")
		}
		close(release)
		select {
		case <-returned:
		case <-time.After(time.Second):
			t.Fatal("collector did not run")
		}
		if got != 4 {
			t.Fatalf("ignored timeout returned %d", got)
		}
	})
}
