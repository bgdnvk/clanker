#!/usr/bin/env bash
# Reproducible fleet-scale read-model harness (10 / 100 / 1,000 / 10,000
# synthetic endpoints, 10 findings each by default). Enforces the SLO envelope
# in TestReadModelScale and writes a machine-readable report.
#
#   ./scripts/loadtest-read-model.sh [sizes] [report-file] [samples]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIZES="${1:-10,100,1000,10000}"
REPORT="${2:-$ROOT/docs/quality/read-model-scale-results.txt}"
SAMPLES="${3:-3}"
case "$REPORT" in
  /*) ;;
  *) REPORT="$ROOT/$REPORT" ;;
esac
export CLANKER_GUARD_LOAD_TEST=1
export CLANKER_GUARD_LOAD_SIZES="$SIZES"
export CLANKER_GUARD_LOAD_SAMPLES="$SAMPLES"
export CLANKER_GUARD_LOAD_REPORT="$REPORT"
mkdir -p "$(dirname "$REPORT")"
rm -f "$REPORT"
cd "$ROOT"
go test ./internal/vuln/api -run '^(TestReadModelScale|TestAgentFleetSteadyState)$' -count=1 -timeout=15m -v
