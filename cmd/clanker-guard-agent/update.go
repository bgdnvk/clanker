package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
	"github.com/bgdnvk/clanker/internal/vuln/service"
)

// cmdUpdate checks for and installs a newer signed agent release.
//
//	clanker-guard-agent update              # check, install, restart the watcher
//	clanker-guard-agent update --check      # report only
//	clanker-guard-agent update --yes        # skip the confirmation prompt
func cmdUpdate(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	checkOnly := fs.Bool("check", false, "report whether a newer release exists without installing it")
	yes := fs.Bool("yes", false, "install without asking")
	base := fs.String("release-base", "", "release origin (default: the one recorded at enrollment, or the built-in default)")
	configPath := fs.String("config", "", "config file (default: user config dir/clanker-guard/agent.json)")
	if err := fs.Parse(args); err != nil {
		return 3
	}

	cfg, err := agent.LoadConfig(configPathOr(configPath))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 3
	}

	updater := &agent.Updater{
		ReleaseBase: firstNonEmpty(*base, cfg.ReleaseBase),
		Version:     version,
		// When the direct origin is edge-blocked, the enrolled server can
		// fetch on the agent's behalf; verification still happens locally.
		MirrorBase:   cfg.Server,
		MirrorToken:  cfg.Token,
		RestartWatch: restartWatcherAfterCLIUpdate,
		Logf:         func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	}
	ctx := context.Background()
	res, err := updater.Check(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 3
	}
	if res.Reason != "" {
		fmt.Println(res.Reason)
		return 0
	}
	fmt.Printf("running %s, latest %s\n", res.Current, res.Latest)
	if *checkOnly {
		return 0
	}
	if !*yes {
		fmt.Fprintf(os.Stderr, "install %s and restart the watcher? [y/N] ", res.Latest)
		var answer string
		fmt.Fscanln(os.Stdin, &answer)
		if answer != "y" && answer != "Y" && answer != "yes" {
			fmt.Println("cancelled: nothing was installed; re-run with --yes to install without asking")
			return 0
		}
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 3
	}
	res, err = updater.Update(ctx, exe, configPathOr(configPath))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 3
	}
	if res.Updated {
		fmt.Printf("updated to %s; the watcher restarts automatically on the new version (no reboot needed)\n", res.Latest)
		return 0
	}
	fmt.Println(res.Reason)
	return 0
}

// cmdUpdateSwap performs the deferred rename on Windows. It runs from the
// staged binary after the previous version has exited.
func cmdUpdateSwap(args []string) int {
	fs := flag.NewFlagSet("update-swap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	from := fs.String("from", "", "staged binary")
	to := fs.String("to", "", "target binary")
	configPath := fs.String("config", "", "agent config path")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if *from == "" || *to == "" {
		fmt.Fprintln(os.Stderr, "error: --from and --to are required")
		return 3
	}
	if err := agent.RunSwapHelper(*from, *to); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 3
	}
	// Restart the watcher under the new binary (service when installed,
	// otherwise detached with no console).
	cfgPath := configPathOr(configPath)
	if cfgPath != "" {
		if err := restartWatcherAfterUpdate(*to, cfgPath); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the new binary is installed but the watcher did not start: %v\n", err)
		}
	}
	return 0
}

// restartWatcherAfterCLIUpdate restarts the agent after an explicit
// `cgagent update`. On Windows the staged swap helper owns the rename and
// restart, so the running CLI must not race it by starting a watcher early.
func restartWatcherAfterCLIUpdate(exePath, configPath string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return restartWatcherAfterUpdate(exePath, configPath)
}

// restartWatcherAfterUpdate makes a newly installed binary live immediately:
// restart the installed background service when there is one, otherwise ask a
// running unmanaged watcher to hand over and start its replacement with a short
// lock wait. A user should never have to reboot or log out after an update.
func restartWatcherAfterUpdate(exePath, configPath string) error {
	ctx := context.Background()
	mgr := service.New(exePath, configPath)
	if st := mgr.Current(ctx); st.Installed {
		if err := mgr.Restart(ctx); err != nil {
			return fmt.Errorf("restart background service: %w", err)
		}
		return nil
	}
	if running, err := agent.WatcherRunning(ctx, configPath); err == nil && running {
		// An unmanaged watcher may be inside a scan. Ask it to spawn its
		// replacement and exit as soon as it is free; the CLI does not start a
		// competing process that would time out on the watch lock.
		return agent.RequestWatcherRestart(configPath, exePath)
	}
	return agent.RestartWatcherDetached(exePath, configPath)
}

// restartWatcherAfterAutoUpdate runs inside the watcher process itself. A
// systemd or launchd service restarts its unit when this process exits, so the
// watcher must not spawn a competing replacement in the same unit. Windows'
// swap helper completes the rename after this process exits and starts the new
// watcher. An unmanaged watcher starts a detached replacement, which waits for
// this process to release the watch lock.
func restartWatcherAfterAutoUpdate(exePath, configPath string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if supervisedByServiceManager() {
		return nil
	}
	mgr := service.New(exePath, configPath)
	if st := mgr.Current(context.Background()); st.Installed && st.Running {
		return nil
	}
	// This process is exiting right away; start the replacement with a lock
	// wait so it acquires the lock as soon as we release it.
	return agent.RestartWatcherDetached(exePath, configPath)
}

func supervisedByServiceManager() bool {
	switch runtime.GOOS {
	case "linux":
		return os.Getenv("INVOCATION_ID") != ""
	case "darwin":
		return os.Getenv("XPC_SERVICE_NAME") != ""
	default:
		return false
	}
}

// configPathOr resolves the config path flag against the default.
func configPathOr(p *string) string {
	if p != nil && *p != "" {
		return *p
	}
	return agent.ConfigPath()
}

// maybeAutoUpdate runs the opted-in daily self-update check. It returns true
// when the binary was replaced and this process must exit; the service manager,
// swap helper, or detached replacement takes over without a reboot.
func maybeAutoUpdate(cfg agent.Config, exePath, configPath string) bool {
	if !cfg.AutoUpdate {
		return false
	}
	now := time.Now()
	if !cfg.LastUpdateCheck.IsZero() && now.Sub(cfg.LastUpdateCheck) < 23*time.Hour {
		return false
	}
	cfg.LastUpdateCheck = now
	if err := saveCheckTime(configPath, cfg, false); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not record the update check: %v\n", err)
	}
	updater := &agent.Updater{
		ReleaseBase:  cfg.ReleaseBase,
		Version:      version,
		RestartWatch: restartWatcherAfterAutoUpdate,
		Logf:         func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	}
	res, err := updater.Update(context.Background(), exePath, configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: self-update check failed: %v\n", err)
		return false
	}
	if res.Reason != "" {
		fmt.Fprintf(os.Stderr, "self-update: %s\n", res.Reason)
		return false
	}
	return res.Updated
}

// pullMu serialises intelligence pulls. Without it a watcher-start rescue
// pull and a pre-scan pull can run concurrently and write the same cache
// file, which makes the scan's own reads of that file block or fail.
var pullMu sync.Mutex

// maybePullIntel refreshes the intelligence cache from the enrolled server
// when it is missing or older than a week. Failures are loud but never fatal:
// the endpoint keeps working with whatever dataset it has.
func maybePullIntel(ctx context.Context, cfg agent.Config, configPath string) {
	pullMu.Lock()
	defer pullMu.Unlock()
	now := time.Now()
	cachePath := scan.DefaultCachePath()
	last, err := agent.SnapshotCVETime(ctx, cachePath)
	present := err == nil && !last.IsZero()
	if !intelRefreshDue(cfg, present, now.Sub(last), present, now) {
		return
	}
	pullCtx, pullCancel := context.WithTimeout(ctx, 50*time.Minute)
	defer pullCancel()
	res, err := agent.PullIntel(pullCtx, cfg, cachePath, func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", a...)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: intelligence pull failed: %v\n", err)
		return
	}
	if res.Pulled && intelDatasetPresent() {
		cfg.LastIntelPull = now
		if err := saveCheckTime(configPath, cfg, true); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not record intelligence pull: %v\n", err)
		}
		fmt.Fprintf(os.Stderr, "intelligence snapshot installed from %s (%d bytes)\n", cfg.Server, res.Bytes)
	}
}

func saveCheckTime(path string, cfg agent.Config, intel bool) error {
	unlock, err := agent.LockConfig(context.Background(), path, "delivery", 10000)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := agent.LoadConfig(path)
	if err != nil {
		return err
	}
	if current.AgentID != cfg.AgentID || current.Server != cfg.Server {
		return fmt.Errorf("enrollment changed during update")
	}
	if intel {
		current.LastIntelPull = cfg.LastIntelPull
	} else {
		current.LastUpdateCheck = cfg.LastUpdateCheck
	}
	return agent.SaveConfig(path, current)
}

// intelRefreshDue decides whether the intelligence cache needs a refresh.
// A fresh FILE is not a fresh DATASET: a first scan creates an empty cache
// database, and skipping the pull because of that file left endpoints
// matching against nothing forever. When the dataset is missing, always try —
// including retrying a pull that failed earlier today.
func intelRefreshDue(cfg agent.Config, cacheExists bool, cacheAge time.Duration, datasetPresent bool, now time.Time) bool {
	if datasetPresent {
		if cacheExists && cacheAge < 7*24*time.Hour && cfg.LastIntelPull.IsZero() {
			return false // fresh enough and actually holds data
		}
		if !cfg.LastIntelPull.IsZero() && now.Sub(cfg.LastIntelPull) < 24*time.Hour {
			return false // tried today and the dataset is fine
		}
		return true // stale or due for the weekly refresh
	}
	return true // no dataset: pull now, every time, until it succeeds
}

func cacheOrDefault(p string) string {
	if p != "" {
		return p
	}
	return scan.DefaultCachePath()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

var _ = filepath.Join
