package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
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
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if *hold < time.Second {
		*hold = time.Second
	}
	if *hold > 30*time.Second {
		*hold = 30 * time.Second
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
	// Flush spooled reports first: if the outage that queued them is over, the
	// dashboard should catch up before new work starts.
	if rep, err := startReporting(*configPath, false); err == nil && rep != nil {
		rep.flushQueue(context.Background(), os.Stderr)
	}
	client := agent.New(cfg.Server, cfg.Token)
	// A restarted agent was possibly interrupted mid-scan: tell the server
	// immediately so its unfinished work is requeued now, not after the
	// 30-minute lease. Best-effort — the lease is the fallback when this
	// call cannot reach the server.
	if err := client.RequeueInterrupted(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not requeue interrupted work: %v\n", err)
	}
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
		if exe, err := os.Executable(); err == nil && maybeAutoUpdate(cfg, exe) {
			return 0
		}
	}
	// Intelligence pull: opt-in (PullIntel) replaces the local dataset when
	// it is missing or older than a week. Additionally, an enrolled endpoint
	// whose local dataset is missing entirely gets a one-shot rescue pull:
	// without any dataset a scan can only report zero findings, which reads
	// as "this system is clean" when it really means "nothing to match
	// against". maybePullIntel keeps its own freshness and backoff guards.
	if shouldPullIntel(cfg, intelDatasetPresent()) {
		maybePullIntel(cfg)
	}

	ctx := context.Background()
	backoff := time.Second
	for {
		task, err := client.ClaimTaskWait(ctx, *hold)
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
			// Connection lost: that is exactly when the dashboard should show the
			// endpoint as unreachable, so back off quietly rather than spamming.
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
			agent.AppendLog("server unreachable: %v", err)
			time.Sleep(backoff)
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		// A successful claim cycle means the server heard us: record the
		// heartbeat so `status` and `health` can say when.
		_ = agent.RecordHeartbeat(agent.Heartbeat{
			At: time.Now().UTC(), Host: cfg.Host, AgentID: cfg.AgentID, Server: cfg.Server,
		})
		// Announce the running version once per process. Idle check-ins carry
		// no version, so without this the dashboard keeps showing the version
		// the agent ENROLLED as until the next scan — a self-updated agent
		// would look outdated indefinitely.
		if !versionAnnounced {
			if err := client.Checkin(ctx, agent.Status{State: "idle", Phase: "idle", Percent: 100, Message: "watching for work", Version: version}); err == nil {
				versionAnnounced = true
			}
		}
		if task != nil {
			// A task runs under a deadline so no single scan or download can
			// wedge the loop: the endpoint always comes back for work.
			taskCtx, cancel := context.WithTimeout(ctx, maxTaskDuration)
			runTask(taskCtx, cfg, task, *configPath)
			cancel()
			if *once {
				return 0
			}
		}
		if *once {
			return 0
		}
	}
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
	// Flush spooled reports first: if the outage that queued them is over, the
	// dashboard should catch up before new work starts.
	if rep, err := startReporting(configPath, false); err == nil && rep != nil {
		rep.flushQueue(context.Background(), os.Stderr)
	}
	client := agent.New(cfg.Server, cfg.Token)
	rep, err := startReporting(configPath, false)
	if err != nil || rep == nil {
		_ = client.CompleteTaskAttempt(ctx, task.ID, task.Attempts, "failed", "agent could not load its config", "")
		return
	}
	// Intelligence before scanning: a dashboard scan must not run against an
	// empty dataset. The pull is serialised and guarded.
	if !datasetReady() {
		_ = client.Checkin(ctx, agent.Status{State: "scanning", Phase: "intelligence", Percent: 40, Message: "pulling the intelligence snapshot", Version: version})
		fmt.Fprintf(os.Stderr, "task %s: intelligence dataset missing; pulling before scanning\n", task.ID)
		maybePullIntel(cfg)
		_ = client.Checkin(ctx, agent.Status{State: "scanning", Phase: "intelligence", Percent: 55, Message: "intelligence snapshot ready", Version: version})
	}
	res, err := scanRun(ctx, scan.Options{
		Format:      "json",
		SkipRender:  true,
		ToolVersion: version,
		Progress:    rep.progress,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	if err != nil {
		_ = client.CompleteTaskAttempt(ctx, task.ID, task.Attempts, "failed", err.Error(), "")
		return
	}
	runID := rep.upload(ctx, res, os.Stderr)
	if runID == "" {
		_ = client.CompleteTaskAttempt(ctx, task.ID, task.Attempts, "failed", "report was not accepted", "")
		return
	}
	printSummary(res)
	status, note := taskOutcome(res.Report.Metadata.Complete, res.Report.Metadata.IncompleteReasons)
	_ = client.CompleteTaskAttempt(ctx, task.ID, task.Attempts, status, note, runID)
	agent.AppendLog("task %s: %s", task.ID, note)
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
	var kev, epss, nvd int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM kev`).Scan(&kev)
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM epss`).Scan(&epss)
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM nvd_sync_history`).Scan(&nvd)
	return kev+epss+nvd > 0, nil
}
