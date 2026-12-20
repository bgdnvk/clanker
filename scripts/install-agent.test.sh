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

# 4. Plain HTTP downloads are refused before curl/wget is invoked.
if out="$(fetch "http://127.0.0.1:1/install-agent.sh" "$TMP/http-download" 2>&1)"; then
  fail "plain HTTP download was accepted"
fi
printf '%s' "$out" | grep -q "require HTTPS" || fail "missing HTTPS error: $out"
[ ! -e "$TMP/http-download" ] || fail "HTTP fetch wrote a destination file"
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
