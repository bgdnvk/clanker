#!/usr/bin/env bash
# Offline dry-run checks for the deployment script's network exposure defaults.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0
ok() { PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; exit 1; }

BASE="https://example.invalid/clanker-guard-agent/releases/download/v9.9.9"

# 1. Default publishes plain HTTP only on loopback.
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --skip-tests --version 9.9.9 --release-base "$BASE" 2>&1)" ||
  fail "default dry-run failed: $out"
printf '%s' "$out" | grep -q -- "-p 127.0.0.1:8787:8787" || fail "default publish is not loopback: $out"
ok

# 2. Non-loopback publish requires explicit acknowledgement.
set +e
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --skip-tests --version 9.9.9 --release-base "$BASE" --publish-addr 0.0.0.0 2>&1)"
code=$?
set -e
[ "$code" -ne 0 ] || fail "public plain-HTTP bind was accepted without opt-in"
printf '%s' "$out" | grep -q "refusing to publish plain HTTP beyond loopback" || fail "missing refusal message: $out"
ok

# 3. Explicit acknowledgement still allows a non-loopback bind (dry-run only).
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --skip-tests --version 9.9.9 --release-base "$BASE" \
  --publish-addr 0.0.0.0 --allow-insecure-public-listen 2>&1)" || fail "opt-in dry-run failed: $out"
printf '%s' "$out" | grep -q -- "-p 0.0.0.0:8787:8787" || fail "opt-in public bind missing: $out"
ok

# 4. Default version comes from the tracked VERSION file.
want_version="$(tr -d '[:space:]' < "$ROOT/VERSION")"
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --skip-tests --release-base "$BASE" 2>&1)" ||
  fail "default-version dry-run failed: $out"
printf '%s' "$out" | grep -q "clanker-guard:${want_version}" || fail "default version does not use VERSION file: $out"
ok

echo "${PASS} deploy exposure checks passed"
