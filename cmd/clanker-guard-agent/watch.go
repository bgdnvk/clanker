package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

// cmdWatch makes the endpoint available for scans requested from the dashboard.
//
// It holds a claim request open instead of polling on a timer: the server answers
// the held request the instant an administrator asks for a scan, so the scan
// starts immediately. The held request is also what marks the endpoint as online —
// an endpoint with no watcher is genuinely unreachable and is shown as offline.
func cmdWatch(args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	hold := fs.Duration("hold", 25*time.Second, "how long to hold each claim request open (max 30s)")
	once := fs.Bool("once", false, "claim and run at most one task, then exit")
	configPath := fs.String("config", "", "agent enrollment config path")
	lockWait := fs.Duration("lock-wait", 0, "wait up to this long for a previous watcher to exit before giving up")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if *hold < time.Second {
		*hold = time.Second
	}
	if *hold > 30*time.Second {
		*hold = 30 * time.Second
	}

	if *configPath == "" {
		*configPath = agent.ConfigPath()
	}
	cfg, err := agent.LoadConfig(*configPath)
	if errors.Is(err, agent.ErrNotEnrolled) {
		fmt.Fprintln(os.Stderr, "error: watch needs an enrolled agent; run:")
		fmt.Fprintln(os.Stderr, "  clanker-guard-agent enroll --server URL --enroll-token TOKEN")
		return 3
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 3
	}
	if err := agent.ValidateTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 3
	}
	if *lockWait < 0 {
		*lockWait = 0
	}
	unlock, err := agent.LockConfig(context.Background(), *configPath, "watch", int(*lockWait/time.Millisecond))
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot start a second watcher:", err)
		return 4
	}
	defer unlock()
	// A replacement watcher may acquire the lock after the previous process
	// exited without consuming its handover marker. Clear any stale marker now
	// that we own the enrollment; ConsumeRestartRequest below handles requests
	// written while this watcher is running.
	agent.ClearRestartRequest(*configPath)
	client := agent.New(cfg.Server, cfg.Token)
	// Recover durable outcomes before returning an interrupted claim to the
	// queue. A one-shot sync is never evidence of a crashed service.
	recoverInterrupted := !*once
	agent.AppendLog("watcher started (server %s, agent %s, version %s)", cfg.Server, cfg.AgentID, version)
	fmt.Fprintf(os.Stderr, "watching %s as %s — scans requested from the dashboard start immediately\n",
		cfg.Server, cfg.AgentID)
	// The watcher runs until stopped, so a console window it owns would stay on the desktop for
	// good. On Windows that window is hidden once the agent is clearly running; a console shared
	// with an operator's shell is never touched. No-op elsewhere.
	hideOwnedConsoleWindow()

	// Opt-in self-update: check the pinned release origin about once a day
	// before doing any work. A successful update replaced this binary, so the
	// process exits and the newly started watcher takes over.
	if cfg.AutoUpdate {
		if exe, err := os.Executable(); err == nil && maybeAutoUpdate(cfg, exe, *configPath) {
			return 0
		}
	}
	// Pull intelligence inside a claimed task so a slow initial download
	// cannot prevent the watcher from establishing contact.

	ctx := context.Background()
	// Announce the running version as soon as the watcher starts, before
	// claiming work. An upgrade then shows the new version on the dashboard
	// immediately even when a scan is already queued; if the server is
	// unreachable the claim loop retries the announcement later.
	versionAnnounced := false
	announceCtx, announceCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := client.Checkin(announceCtx, agent.Status{State: "idle", Phase: "idle", Percent: 100, Message: "watching for work", Version: version}); err == nil {
		versionAnnounced = true
	}
	announceCancel()
	backoff := time.Second
	for {
		if consumeRestartAndHandover(*configPath, *once) {
			return 0
		}
		// Replay before polling, including the first poll after reconnect.
		// A revoked credential is terminal for uploads as well as claims.
		var task *agent.Task
		err := flushPending(*configPath)
		if err == nil {
			tryRequeueInterrupted(ctx, client, &recoverInterrupted)
		}
		if err == nil {
			task, err = client.ClaimTaskWait(ctx, *hold)
		}
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			// A revoked or replaced credential is terminal: the server will reject every claim
			// until this endpoint enrolls again, so looping only fills the log with the same
			// warning. Say what happened and what to run, then stop.
			var revoked *agent.RevokedError
			if errors.As(err, &revoked) {
				fmt.Fprintln(os.Stderr, "error: "+revoked.Error())
				fmt.Fprintln(os.Stderr, "this endpoint has to enroll again to reconnect; the dashboard shows the command:")
				enroll := fmt.Sprintf("  clanker-guard-agent enroll --server %s --enroll-token <token>", cfg.Server)
				if *configPath != "" {
					enroll += " --config " + *configPath
				}
				fmt.Fprintln(os.Stderr, enroll)
				return 4
			}
			var protoErr *agent.ProtocolError
			if errors.As(err, &protoErr) {
				fmt.Fprintln(os.Stderr, "error: "+protoErr.Error())
				fmt.Fprintln(os.Stderr, "upgrade the older side (agent or dashboard server) so their protocol ranges overlap, then restart the watcher")
				return 4
			}
			// Connection lost: that is exactly when the dashboard should show the
			// endpoint as unreachable, so back off quietly rather than spamming.
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
			agent.AppendLog("server unreachable: %v", err)
			if *once {
				return 4
			}
			time.Sleep(backoff)
			backoff = min(30*time.Second, 2*backoff)
			continue
		}
		backoff = time.Second
		// A successful claim cycle means the server heard us: record the
		// heartbeat so `status` and `health` can say when.
		_ = agent.RecordHeartbeatAt(*configPath, agent.Heartbeat{
			At: time.Now().UTC(), Host: cfg.Host, AgentID: cfg.AgentID, Server: cfg.Server,
		})
		// Fallback announcement when the startup check-in failed because the
		// server was unreachable: retry once the claim loop reconnects.
		if !versionAnnounced && task == nil {
			if err := client.Checkin(ctx, agent.Status{State: "idle", Phase: "idle", Percent: 100, Message: "watching for work", Version: version}); err == nil {
				versionAnnounced = true
			}
		}
		if consumeRestartAndHandover(*configPath, *once) {
			return 0
		}
		if task != nil {
			// A task runs under a deadline so no single scan or download can
			// wedge the loop: the endpoint always comes back for work.
			taskCtx, cancel := context.WithTimeout(ctx, maxTaskDuration)
			runTask(taskCtx, cfg, task, *configPath)
			cancel()
			if *once {
				if err := flushPending(*configPath); err != nil {
					fmt.Fprintln(os.Stderr, err)
					return 4
				}
			}
		}
		if *once {
			return 0
		}
	}
}

// restartWatcherForHandover is a seam for tests; production starts the real
// replacement watcher detached.
var restartWatcherForHandover = agent.RestartWatcherDetached

// consumeRestartAndHandover handles an update request written while this
// watcher is running. It starts the replacement binary with a lock wait, then
// returns so this process exits and releases the watch lock. The replacement
// clears the marker after acquiring the lock and requeues any claimed work.
func consumeRestartAndHandover(configPath string, once bool) bool {
	target, requested := agent.ConsumeRestartRequest(configPath)
	if !requested {
		return false
	}
	fmt.Fprintln(os.Stderr, "watcher restart requested; handing over to the new version")
	agent.AppendLog("watcher restart requested; exiting for the replacement process")
	if once {
		return true
	}
	if target == "" {
		if exe, err := os.Executable(); err == nil {
			target = strings.TrimSuffix(exe, " (deleted)")
		}
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "warning: restart requested but the replacement binary path is unknown")
		return true
	}
	if err := restartWatcherForHandover(target, configPath); err != nil {
		fmt.Fprintf(os.Stderr, "warning: restart requested but the replacement watcher did not start: %v\n", err)
		agent.AppendLog("restart handover failed: %v", err)
	}
	return true
}

// tryRequeueInterrupted retries an interrupted-task requeue until the server
// confirms it. The pending flag stays set on failure so a transient outage
// cannot silently forget the requeue and wedge the endpoint behind a stale
// running task until lease expiry.
func tryRequeueInterrupted(ctx context.Context, client *agent.Client, pending *bool) {
	if pending == nil || !*pending {
		return
	}
	if err := client.RequeueInterrupted(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not requeue interrupted work: %v\n", err)
		return
	}
	*pending = false
}

// maxTaskDuration bounds one claimed task end to end, including the
// intelligence pull. Well above a full assessment, far below "forever".
var maxTaskDuration = 90 * time.Minute

// scanRun and datasetReady are seams: production uses the real scan and the
// real dataset check; tests substitute a fixed scan result so the task handler,
// API, store and readback are the code under test.
var (
	scanRun      = scan.Run
	datasetReady = intelDatasetPresent
)

// runTask executes one claimed scan and reports the outcome. The report is
// uploaded even when the scan was incomplete, so partial evidence is kept, but
// the task only succeeds when the stored report declares complete coverage.
func runTask(ctx context.Context, cfg agent.Config, task *agent.Task, configPath string) {
	agent.AppendLog("task %s: starting scan", task.ID)
	fmt.Fprintf(os.Stderr, "task %s: running scan\n", task.ID)
	client := agent.New(cfg.Server, cfg.Token)
	rep, err := startReporting(configPath, false)
	if err != nil || rep == nil || rep.cfg.AgentID != cfg.AgentID || rep.cfg.Server != cfg.Server {
		failCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := client.CompleteTaskAttempt(failCtx, task.ID, task.Attempts, "failed", "agent configuration unavailable", ""); err != nil {
			agent.AppendLog("cannot report failed task %s: %v", task.ID, err)
		}
		return
	}
	rep.claim = agent.Delivery{TaskID: task.ID, Attempt: task.Attempts}
	pulseCtx, stop := context.WithCancel(ctx)
	defer stop()
	go heartbeatTask(pulseCtx, client, rep.cfg, task, configPath, 20*time.Second)
	if shouldPullIntel(rep.cfg, datasetReady()) {
		rep.progress(scan.Stage{Name: "intelligence", Percent: 1, Detail: "checking intelligence snapshot"})
		maybePullIntel(ctx, rep.cfg, configPath)
		if datasetReady() {
			rep.progress(scan.Stage{Name: "intelligence", Percent: 2, Detail: "intelligence snapshot ready"})
		} else {
			// OSV can still provide evidence. The scanner must decide coverage
			// from the actual inventory, never from a progress message.
			rep.progress(scan.Stage{Name: "intelligence", Percent: 2, Detail: "NVD unavailable, application coverage may be incomplete"})
		}
	}
	res, err := scanRun(ctx, scan.Options{
		Format:      "json",
		SkipRender:  true,
		ToolVersion: version,
		Progress:    rep.progress,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	// A timed-out scan still has to deliver its failure.
	deliveryCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err != nil {
		rep.claim.Status, rep.claim.Note = "failed", err.Error()
		if err := rep.deliver(deliveryCtx, nil, "", os.Stderr); err != nil {
			agent.AppendLog("task %s: failure delivery: %v", task.ID, err)
		}
		return
	}
	if rep.upload(deliveryCtx, res, os.Stderr) == "" {
		agent.AppendLog("task %s: delivery unconfirmed", task.ID)
		return
	}
	printSummary(res)
	agent.AppendLog("task %s: %s", task.ID, rep.claim.Note)
}

// shouldPullIntel decides whether the watcher refreshes the intelligence
// cache: the explicit opt-in, or a rescue pull when the dataset is missing.
func shouldPullIntel(cfg agent.Config, datasetPresent bool) bool {
	return cfg.PullIntel || !datasetPresent
}

// versionAnnounced marks that this process has told the server which binary
// version it runs. It changes only when the binary is replaced, so announcing
// once per process start is enough.
var versionAnnounced = false

// intelDatasetPresent reports whether the per-user intelligence cache holds a
// usable dataset. The file existing is NOT enough: a first scan creates an
// empty cache database, and checking only for the file meant the rescue pull
// never fired afterwards and every scan matched against nothing.
func intelDatasetPresent() bool {
	present, err := intelDatasetPresentAt(scan.DefaultCachePath())
	return err == nil && present
}

func intelDatasetPresentAt(cachePath string) (bool, error) {
	st, err := intel.OpenStore(cachePath)
	if err != nil {
		return false, err
	}
	defer st.Close()
	if err := nvd.EnsureSchema(st.DB()); err != nil {
		return false, err
	}
	_, usable, err := nvd.NewStore(st.DB()).UsableCVEs(context.Background())
	return usable, err
}

func flushPending(path string) error {
	rep, err := startReporting(path, false)
	if err != nil {
		return err
	}
	if rep == nil {
		return agent.ErrNotEnrolled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return rep.flushQueue(ctx, os.Stderr)
}

func heartbeatTask(ctx context.Context, client *agent.Client, cfg agent.Config, task *agent.Task, path string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ping, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := client.Checkin(ping, agent.Status{
				State: agentStateScanning, TaskID: task.ID, Attempt: task.Attempts, Heartbeat: true,
			})
			cancel()
			if err == nil {
				_ = agent.RecordHeartbeatAt(path, agent.Heartbeat{At: time.Now().UTC(), Host: cfg.Host, AgentID: cfg.AgentID, Server: cfg.Server})
			} else if ctx.Err() == nil {
				agent.AppendLog("task %s heartbeat: %v", task.ID, err)
			}
		}
	}
}
