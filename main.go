package main

import (
	_ "embed"
	"fmt"
	"os"
	"strings"

	"github.com/bgdnvk/clanker/cmd"
)

// VERSION is the single authoritative server/CLI version. The deploy and
// release builds still stamp cmd.Version via -ldflags, but local builds and
// `clanker version` now report the tracked VERSION instead of "dev".
//
//go:embed VERSION
var versionFile string

func main() {
	if v := strings.TrimSpace(versionFile); v != "" {
		cmd.Version = v
	}
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		// A subcommand may already have set a more specific exit code (for
		// example 3 for a configuration error, 2 for policy findings).
		if code := cmd.ExitCode(); code != 0 {
			os.Exit(code)
		}
		os.Exit(1)
	}
	// Honour the documented assessment exit codes (2 findings, 4 incomplete).
	if code := cmd.ExitCode(); code != 0 {
		os.Exit(code)
	}
}
