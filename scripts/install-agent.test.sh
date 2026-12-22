#!/usr/bin/env bash
# Offline regression checks for the Linux/macOS agent installer and release builder.
# Run with: bash scripts/install-agent.test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0
ok() { PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; exit 1; }

extract_fn() {
  local name="$1" file="$2"
  awk -v needle="${name}() {" '
    index($0, needle) == 1 { printing = 1 }
    printing { print }
    printing && $0 == "}" { exit }
  ' "$file"
}

eval "$(sed -n "/^SIGNING_PUBKEY='/,/^-----END PUBLIC KEY-----'\$/p" "$ROOT/scripts/install-agent.sh")"
eval "$(extract_fn verify_manifest_signature "$ROOT/scripts/install-agent.sh")"
eval "$(extract_fn fetch "$ROOT/scripts/install-agent.sh")"
eval "$(extract_fn verify "$ROOT/scripts/install-agent.sh")"
eval "$(extract_fn require_curl "$ROOT/scripts/install-agent.sh")"
eval "$(extract_fn agent_config_path "$ROOT/scripts/install-agent.sh")"
eval "$(extract_fn service_restart_needed "$ROOT/scripts/install-agent.sh")"

# 1. Valid pinned-key signature verifies.
VALID="$TMP/valid"
mkdir -p "$VALID"
cp "$ROOT/scripts/testdata/manifest.txt" "$VALID/SHA256SUMS"
cp "$ROOT/scripts/testdata/manifest.txt.sig" "$VALID/SHA256SUMS.sig"
verify_manifest_signature "$VALID" >/dev/null
ok

# 2. Missing signature is refused (unsigned release / HTTPS without signature).
NOSIG="$TMP/nosig"
mkdir -p "$NOSIG"
cp "$ROOT/scripts/testdata/manifest.txt" "$NOSIG/SHA256SUMS"
if out="$(verify_manifest_signature "$NOSIG" 2>&1)"; then
  fail "unsigned release manifest was accepted"
fi
printf '%s' "$out" | grep -q "refusing to install an unsigned release" || fail "missing unsigned-release error: $out"
ok

# 3. Tampered manifest is refused.
TAMPER="$TMP/tamper"
mkdir -p "$TAMPER"
cp "$ROOT/scripts/testdata/manifest.txt" "$TAMPER/SHA256SUMS"
cp "$ROOT/scripts/testdata/manifest.txt.sig" "$TAMPER/SHA256SUMS.sig"
printf 'x' >> "$TAMPER/SHA256SUMS"
if verify_manifest_signature "$TAMPER" >/dev/null 2>&1; then
  fail "tampered manifest was accepted"
fi
ok

# 4. Plain HTTP downloads are refused before curl is invoked.
if out="$(fetch "http://127.0.0.1:1/install-agent.sh" "$TMP/http-download" 2>&1)"; then
  fail "plain HTTP download was accepted"
fi
printf '%s' "$out" | grep -q "require HTTPS" || fail "missing HTTPS error: $out"
[ ! -e "$TMP/http-download" ] || fail "HTTP fetch wrote a destination file"
ok

# 4b. curl is a hard prerequisite: missing curl fails the preflight with exit 3
# before creating the install dir, and fetch has no wget fallback.
NOCURL="$TMP/no-curl-bin"
mkdir -p "$NOCURL"
set +e
out="$(PATH="$NOCURL" require_curl 2>&1)"
code=$?
set -e
[ "$code" = "3" ] || fail "require_curl exit code = $code, want 3"
printf '%s' "$out" | grep -q "curl is required" || fail "missing curl prerequisite message: $out"
set +e
out="$(PATH="$NOCURL" fetch "https://example.invalid/agent" "$TMP/no-curl-download" 2>&1)"
code=$?
set -e
[ "$code" = "3" ] || fail "fetch without curl exit code = $code, want 3"
printf '%s' "$out" | grep -q "curl is required" || fail "fetch without curl did not explain the prerequisite: $out"
[ ! -e "$TMP/no-curl-download" ] || fail "fetch without curl wrote a destination file"
# The full installer must fail before installing anything when curl is absent.
ln -s "$(command -v uname)" "$NOCURL/uname"
TARGET_BIN="$TMP/not-installed-bin"
set +e
out="$(PATH="$NOCURL" /bin/bash "$ROOT/scripts/install-agent.sh" --version 9.9.9 --bin-dir "$TARGET_BIN" 2>&1)"
code=$?
set -e
[ "$code" = "3" ] || fail "installer without curl exit code = $code, want 3"
printf '%s' "$out" | grep -q "curl is required" || fail "installer without curl did not report the prerequisite: $out"
[ ! -e "$TARGET_BIN" ] || fail "installer created the bin directory before checking curl"
ok

# 4c. Updating an already-enrolled host without --server must refresh/restart
# the service so the new binary reports immediately without a reboot. Fresh
# installs, --no-service, --watch and unenrolled hosts must not take that path.
AGENT_CONFIG="$TMP/update-agent.json"
SERVER=""
SERVICE=1
WATCH=0
if service_restart_needed; then fail "update restart triggered without an enrollment config"; fi
: > "$AGENT_CONFIG"
if ! service_restart_needed; then fail "enrolled update did not schedule a service restart"; fi
SERVER="https://guard.example"
if service_restart_needed; then fail "re-enrollment should use the install service path, not the update path"; fi
SERVER=""
SERVICE=0
if service_restart_needed; then fail "--no-service must not restart/install a service"; fi
SERVICE=1
WATCH=1
if service_restart_needed; then fail "--watch must stay foreground and not install a service"; fi
WATCH=0
CLANKER_GUARD_AGENT_CONFIG="$TMP/other-missing.json"
AGENT_CONFIG="$(agent_config_path)"
if service_restart_needed; then fail "missing configured enrollment path triggered restart"; fi
unset CLANKER_GUARD_AGENT_CONFIG
ok

# 5. Release builder refuses to build without a signing key before compiling.
if out="$(env -u CLANKER_GUARD_SIGNING_KEY bash "$ROOT/scripts/build-agent-release.sh" 9.9.9 "$TMP/out" 2>&1)"; then
  fail "unsigned release build was accepted"
fi
printf '%s' "$out" | grep -q "refusing to build an unsigned release" || fail "missing unsigned-build error: $out"
ok

# 6. Release builder refuses a missing signing-key file.
if out="$(CLANKER_GUARD_SIGNING_KEY="$TMP/does-not-exist.key" bash "$ROOT/scripts/build-agent-release.sh" 9.9.9 "$TMP/out2" 2>&1)"; then
  fail "missing signing key file was accepted"
fi
printf '%s' "$out" | grep -q "does not exist" || fail "missing key-file error: $out"
ok

# 7. A tampered artifact or a manifest missing the requested artifact is refused.
printf 'artifact-bytes' > "$TMP/artifact"
printf '0000000000000000000000000000000000000000000000000000000000000000  artifact\n' > "$TMP/wrong-sums"
if ( verify "$TMP/artifact" "$TMP/wrong-sums" artifact >/dev/null 2>&1 ); then
  fail "artifact with mismatched checksum was accepted"
fi
printf 'deadbeef  other-artifact\n' > "$TMP/other-sums"
if ( verify "$TMP/artifact" "$TMP/other-sums" artifact >/dev/null 2>&1 ); then
  fail "manifest without the requested artifact was accepted"
fi
ok

echo "${PASS} Linux installer checks passed"
