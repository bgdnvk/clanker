#!/usr/bin/env bash
# Verify master is protected with the required CI and Security checks.
# Used by the release workflow and as a manual release-runbook gate.
set -euo pipefail
REPO="${1:-${GITHUB_REPOSITORY:-derekzacharias/clanker}}"
BRANCH="${BRANCH:-master}"
TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [ -z "$TOKEN" ]; then
  echo "error: GH_TOKEN or GITHUB_TOKEN is required" >&2
  exit 2
fi
api=(curl -fsS -H "Authorization: token $TOKEN" -H "Accept: application/vnd.github+json")
body="$("${api[@]}" "https://api.github.com/repos/$REPO/branches/$BRANCH/protection")"
python3 - "$body" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
required = {
    "Lint",
    "Guard scanner and agent regressions",
    "Race detector (Guard)",
    "Go tests",
    "Native Windows tests and installer",
    "Web build and unit tests",
    "Playwright (chromium)",
    "Playwright (firefox)",
    "Playwright (webkit)",
    "Build (darwin/amd64)",
    "Build (darwin/arm64)",
    "Go vulnerability check",
    "Static analysis (gosec)",
    "Read model fleet-scale harness (10-10,000 endpoints)",
    "Container image scan",
}
checks = set((data.get("required_status_checks") or {}).get("contexts") or [])
missing = sorted(required - checks)
if missing:
    print("error: master protection is missing required checks: " + ", ".join(missing), file=sys.stderr)
    sys.exit(1)
if data.get("required_pull_request_reviews") is None:
    print("error: master protection does not require pull requests", file=sys.stderr)
    sys.exit(1)
if (data.get("enforce_admins") or {}).get("enabled") is not True:
    print("error: master protection does not enforce rules for administrators", file=sys.stderr)
    sys.exit(1)
print(f"branch protection ok: {len(checks)} required checks, pull requests required, admins enforced")
PY
