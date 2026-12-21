// Command clanker-guard-agent is the standalone endpoint agent.
//
// It performs local software inventory and vulnerability assessment with no
// cloud dependency, no service installation and no privileges by default.
//
//	clanker-guard-agent scan --local
//	clanker-guard-agent feeds update
//	clanker-guard-agent scan --local --format json --output findings.json
//	clanker-guard-agent uninstall --yes
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/msrc"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
	"github.com/bgdnvk/clanker/internal/vuln/service"
)

// version is injected at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage("")
		return 0
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:])
	case "feeds":
		return cmdFeeds(args[1:])
	case "inventory":
		return cmdInventory(args[1:])
	case "ask":
		return cmdAsk(args[1:])
	case "enroll":
		return cmdEnroll(args[1:])
	case "status":
		return cmdAdminStatus(args[1:])
	case "health", "doctor":
		return cmdHealth(args[1:])
	case "diagnostics":
		return cmdDiagnostics(args[1:])
	case "test-connection":
		return cmdTestConnection(args[1:])
	case "config":
		return cmdConfig(args[1:])
	case "logs":
		return cmdLogs(args[1:])
	case "sync":
		return cmdSync(args[1:])
	case "repair":
		return cmdRepair(args[1:])
	case "watch":
		return cmdWatch(args[1:])
	case "service":
		return cmdService(args[1:])
	case "update":
		return cmdUpdate(args[1:])
	// update-swap is the Windows updater's deferred rename step. It runs from
	// the staged binary and is not an operator command, so it is hidden from
	// usage.
	case "update-swap":
		return cmdUpdateSwap(args[1:])
	case "uninstall":
		return cmdUninstall(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("clanker-guard-agent %s\n", version)
		return 0
	case "help", "--help", "-h":
		usage("")
		return 0
	default:
		usage("unknown command: " + args[0])
		return 3
	}
}

func usage(errMsg string) {
	if errMsg != "" {
		fmt.Fprintln(os.Stderr, "error: "+errMsg)
	}
	fmt.Fprint(os.Stderr, `clanker-guard-agent — local, evidence-based vulnerability assessment

Usage:
  clanker-guard-agent scan [--local] [--offline] [--format json|markdown|sarif|html]
                           [--output FILE] [--fail-on SEVERITY] [--fail-on-kev]
                           [--cache FILE] [--no-python] [--no-npm] [--no-ruby] [--quiet]
  clanker-guard-agent inventory [--format json|markdown]
  clanker-guard-agent feeds update [--with-osv] | feeds status
  clanker-guard-agent ask "question"
  clanker-guard-agent enroll --server URL --enroll-token TOKEN [--host NAME]
  clanker-guard-agent status [--json]            comprehensive agent + service status
  clanker-guard-agent health [--json]            read-only health assessment
  clanker-guard-agent diagnostics [--json]       health checks + technical details
  clanker-guard-agent test-connection [--json]   reachability, TLS and credential probe
  clanker-guard-agent config [--json]            sanitized configuration (never the token)
  clanker-guard-agent logs [-n 50]               recent agent log entries
  clanker-guard-agent sync                        check in and run one pending task
  clanker-guard-agent repair [--dry-run] [--yes] detect and fix installation problems
  clanker-guard-agent watch [--hold 25s] [--once]
  clanker-guard-agent service install|uninstall|start|stop|restart|status
  clanker-guard-agent doctor                      alias of health
  clanker-guard-agent update [--check]           signed self-update
  clanker-guard-agent uninstall [--yes]
  clanker-guard-agent version

Once enrolled, scan reports its status while it runs and uploads the finished
report to that server. Without enrollment the agent never opens a connection
except to api.osv.dev for advisory lookups.

Exit codes (scan): 0 clean, 2 findings above policy, 3 configuration
error, 4 incomplete assessment (reduced coverage).

Exit codes (administrative commands): 0 ok, 1 general, 2 degraded,
3 stopped/unavailable, 4 connectivity, 5 authentication/registration,
6 configuration, 7 permissions, 8 invalid usage. The worst problem wins.
`)
}

func cmdScan(args []string) int {
	return boundedScan(args, maxTaskDuration, 5*time.Second)
}

// Only the standalone CLI uses this guard. Returning to main ends the process
// even if a collector cannot be interrupted by context cancellation.
func boundedScan(args []string, limit, grace time.Duration) int {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- foregroundScan(ctx, args) }()
	select {
	case code := <-done:
		if ctx.Err() == nil {
			return code
		}
	case <-ctx.Done():
		// Allow normal cleanup (transactions, subprocesses, report files).
		select {
		case <-done:
		case <-time.After(grace):
		}
	}
	fmt.Fprintf(os.Stderr, "error: local scan exceeded %s; results may be incomplete\n", limit)
	return 4
}

func foregroundScan(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		local          = fs.Bool("local", true, "assess this endpoint")
		offline        = fs.Bool("offline", false, "use only cached intelligence")
		format         = fs.String("format", "json", "json, markdown, sarif or html")
		output         = fs.String("output", "", "report path ('-' for stdout)")
		cachePath      = fs.String("cache", "", "intelligence cache path")
		failOn         = fs.String("fail-on", "", "exit 2 at or above this severity")
		failOnKEV      = fs.Bool("fail-on-kev", false, "exit 2 for KEV findings")
		noPython       = fs.Bool("no-python", false, "skip Python inventory")
		noNPM          = fs.Bool("no-npm", false, "skip npm inventory")
		noRuby         = fs.Bool("no-ruby", false, "skip Ruby inventory")
		quiet          = fs.Bool("quiet", false, "suppress the human summary")
		notAffected    = fs.Bool("include-not-affected", false, "include not-affected records")
		criticality    = fs.Float64("asset-criticality", 0, "asset criticality 0..1")
		noReport       = fs.Bool("no-report", false, "do not upload the report even if enrolled")
		configPath     = fs.String("config", "", "agent enrollment config path")
		windowsCatalog = fs.String("windows-catalog", "", "offline WSUSSCN2 catalog (.cab or extracted XML) for Windows applicability")
	)
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if !*local {
		fmt.Fprintln(os.Stderr, "error: only endpoint assessment (--local) is implemented in this build")
		return 3
	}
	// Enrolled agents announce what they are doing while the scan runs; an
	// unenrolled agent stays local (startReporting returns nil).
	rep, err := startReporting(*configPath, *noReport)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: ignoring unusable agent config: "+err.Error())
	}
	progress := func(scan.Stage) {}
	if rep != nil {
		progress = rep.progress
		// Deliver anything left over from a previous outage before starting work.
		rep.flushQueue(ctx, os.Stderr)
	}

	if ctx.Err() != nil {
		return 4
	}
	res, err := scanRun(ctx, scan.Options{
		CachePath:          *cachePath,
		Offline:            *offline,
		Format:             *format,
		OutputPath:         *output,
		IncludeNotAffected: *notAffected,
		NoPython:           *noPython,
		NoNpm:              *noNPM,
		NoRuby:             *noRuby,
		Policy:             model.Policy{FailOnSeverity: *failOn, FailOnKEV: *failOnKEV},
		ToolVersion:        version,
		AssetCriticality:   *criticality,
		Progress:           progress,
		WindowsCatalogPath: *windowsCatalog,
		Stdout:             os.Stdout,
		Stderr:             os.Stderr,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 4
	}
	if ctx.Err() != nil {
		return 4
	}
	if !*quiet {
		printSummary(res)
	}
	// A failed report must not change the assessment result: the findings are the
	// product, the upload is telemetry.
	if rep != nil {
		_ = rep.upload(ctx, res, os.Stderr)
	}
	return res.ExitCode
}

func printSummary(res scan.Result) {
	rep := res.Report
	fmt.Fprintf(os.Stderr, "clanker-guard-agent %s — %s (%s %s)\n", rep.Metadata.ToolVersion,
		rep.Metadata.Host, rep.Inventory.Asset.OS, rep.Inventory.Asset.OSVersion)
	fmt.Fprintf(os.Stderr, "packages: %d  |  actionable findings: %d/%d  |  KEV: %d\n",
		rep.Metadata.Coverage.PackagesInspected, rep.Summary.Actionable, rep.Summary.Total, rep.Summary.KEVCount)
	for i, f := range rep.Findings {
		if i >= 5 {
			break
		}
		fmt.Fprintf(os.Stderr, "  %-28s %-18s %-18s %-8s risk %.1f\n",
			f.Product, f.InstalledVersion, f.VulnerabilityID, f.Severity, f.RiskScore)
	}
	if res.OutputPath != "" {
		fmt.Fprintf(os.Stderr, "report: %s\n", res.OutputPath)
	}
}

func cmdFeeds(args []string) int {
	if len(args) == 0 {
		usage("feeds requires update or status")
		return 3
	}
	switch args[0] {
	case "update":
		fs := flag.NewFlagSet("feeds update", flag.ContinueOnError)
		withOSV := fs.Bool("with-osv", false, "also cache OSV advisories for this host")
		withMSRC := fs.Bool("with-msrc", runtime.GOOS == "windows",
			"also import Microsoft Security Update Guide advisories (default on Windows)")
		msrcMonths := fs.Int("msrc-months", msrc.DefaultMonths, "how many monthly Microsoft advisories to import")
		cachePath := fs.String("cache", "", "intelligence cache path")
		if err := fs.Parse(args[1:]); err != nil {
			return 3
		}
		if _, err := scan.UpdateFeeds(context.Background(), *cachePath, *withOSV, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return 4
		}
		if *withMSRC {
			if err := scan.SyncMSRC(context.Background(), *cachePath, *msrcMonths, os.Stderr); err != nil {
				fmt.Fprintln(os.Stderr, "warning: Microsoft advisories not imported: "+err.Error())
				return 4
			}
		}
		return 0
	case "pull":
		fs := flag.NewFlagSet("feeds pull", flag.ContinueOnError)
		cachePath := fs.String("cache", "", "intelligence cache path")
		configPath := fs.String("config", "", "config file (default: user config dir/clanker-guard/agent.json)")
		fs.Parse(args[1:])
		cfg, err := agent.LoadConfig(configPathOr(configPath))
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return 3
		}
		pullCtx, pullCancel := context.WithTimeout(context.Background(), 50*time.Minute)
		defer pullCancel()
		res, err := agent.PullIntel(pullCtx, cfg, cacheOrDefault(*cachePath), func(format string, a ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", a...)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return 4
		}
		if !res.Pulled {
			fmt.Println(res.Reason)
			return 0
		}
		fmt.Printf("intelligence snapshot installed: %d bytes, sha256 %s (built %s)\n", res.Bytes, res.SHA256, res.BuiltAt)
		return 0
	case "status":
		fs := flag.NewFlagSet("feeds status", flag.ContinueOnError)
		cachePath := fs.String("cache", "", "intelligence cache path")
		if err := fs.Parse(args[1:]); err != nil {
			return 3
		}
		if err := scan.FeedStatus(context.Background(), *cachePath, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return 4
		}
		return 0
	default:
		usage("unknown feeds subcommand: " + args[0])
		return 3
	}
}

func cmdInventory(args []string) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	format := fs.String("format", "json", "json or markdown")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if err := scan.InventoryOnly(context.Background(), "", *format, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 4
	}
	return 0
}

func cmdAsk(args []string) int {
	if len(args) == 0 {
		usage(`ask requires a question, e.g. ask "what should I patch first?"`)
		return 3
	}
	cachePath := scan.DefaultCachePath()
	// allow --cache before or after the question
	var parts []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--cache" && i+1 < len(args) {
			cachePath = args[i+1]
			i++
			continue
		}
		parts = append(parts, args[i])
	}
	store, err := intel.OpenStore(cachePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 4
	}
	defer store.Close()
	_, payload, err := store.LatestRun(context.Background(), "")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: no stored assessment; run `clanker-guard-agent scan --local` first")
		return 3
	}
	var rep model.Report
	if err := json.Unmarshal(payload, &rep); err != nil {
		fmt.Fprintln(os.Stderr, "error: stored report is unreadable")
		return 4
	}
	fmt.Println(scan.Ask(rep, strings.Join(parts, " ")))
	return 0
}

// cmdUninstall removes the agent binary and its cache, nothing else. It never
// touches package-manager state and leaves no service behind because none is
// installed by default.
func cmdUninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "confirm removal")
	keepCache := fs.Bool("keep-cache", false, "keep the intelligence cache")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	// Stop the service first: removing the binary underneath a running unit leaves
	// the supervisor restarting a file that no longer exists.
	exe, _ := os.Executable()
	if exe != "" {
		if _, err := service.New(exe, agent.ConfigPath()).Uninstall(context.Background()); err == nil {
			fmt.Fprintln(os.Stderr, "removed the background service")
		}
	}
	cacheDir := filepath.Dir(scan.DefaultCachePath())
	agentConfig := agent.ConfigPath()
	if !*yes {
		fmt.Fprintf(os.Stderr, "This will remove:\n  - %s\n  - %s (unless --keep-cache)\n  - %s (agent enrollment)\nRe-run with --yes to confirm.\n",
			exe, cacheDir, agentConfig)
		return 3
	}
	if err := agent.RemoveConfig(agentConfig); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not remove agent config: "+err.Error())
	} else {
		fmt.Fprintf(os.Stderr, "removed %s\n", agentConfig)
	}
	if !*keepCache {
		if err := removeUninstallCache(cacheDir, exe); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not remove cache: "+err.Error())
		} else {
			fmt.Fprintf(os.Stderr, "removed %s\n", cacheDir)
		}
	}
	// Remove the binary last so failure above still leaves a usable agent.
	// Windows locks the running image, so the deletion is deferred to a
	// detached helper that finishes the job once this process has exited.
	if err := scheduleSelfDelete(exe); err != nil {
		fmt.Fprintf(os.Stderr, "could not remove %s: %v\nRemove it manually.\n", exe, err)
		return 4
	}
	fmt.Fprintf(os.Stderr, "removed %s\n", exe)
	return 0
}
