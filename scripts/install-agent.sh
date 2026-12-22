#!/usr/bin/env bash
# install-agent.sh — install clanker-guard-agent with verified artifact integrity.
#
#   curl -fsSL <base-url>/install-agent.sh | bash -s -- --version 0.1.0
#
# Prerequisites:
#   curl is required to download the release artifacts (there is no wget fallback),
#   along with openssl and sha256sum (or shasum on macOS). Linux or macOS only.
#
# Options:
#   --version VERSION   release version to install (required unless CLANKER_GUARD_VERSION)
#   --base-url URL      release base URL (default: CLANKER_GUARD_BASE_URL or GitHub releases)
#   --bin-dir DIR       install directory (default: $HOME/.local/bin, or /usr/local/bin when writable)
#   --server URL        Clanker Guard server to report to (enrolls the endpoint)
#   --enroll-token T    enrollment token from Settings → Agents (needed for --server)
#   --no-scan           install and enroll, but do not run the first assessment
#   --watch             keep watching in the foreground instead of installing a
#                       background service (containers, debugging)
#   --no-service        do not install the background service; the endpoint will
#                       only be reachable while you run `watch` yourself
#   --scan              run a local assessment immediately after installing
#   --no-path           do not add the bin directory to the shell PATH
#   --yes               non-interactive (accepted for scripted use; this installer never prompts)
#
# Security properties:
#   * Refuses unsigned releases: the release manifest must carry a valid Ed25519
#     signature from the pinned key, over HTTPS, before any artifact is trusted.
#   * Never executes an unverified download: the artifact is checked against the
#     signed SHA-256 manifest before it is moved into place.
#   * With --server, the endpoint enrolls and reports its findings and status to
#     that server only, and installs a background service so the dashboard can
#     ask it for scans (--no-service opts out). Without --server nothing is
#     uploaded anywhere. On a host that is already enrolled, an update without
#     --server refreshes and restarts the existing background service on the
#     new binary so the endpoint reports the new version immediately (no reboot).
#   * The bin directory is added to the user's shell startup files when it is
#     not already on PATH, so `clanker-guard-agent ...` works in new shells
#     (--no-path opts out).
#   * The service is removed by: clanker-guard-agent uninstall --yes
#   * Uninstall with: clanker-guard-agent uninstall --yes
set -euo pipefail

# Public half of the release signing key. Pinned here on purpose: if this key is
# wrong, every install fails loudly instead of silently trusting a swapped checksum.
# Rotation: ship an installer that trusts both keys, then drop the old one.
SIGNING_PUBKEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAddak3m8jw7qjzUpeyOrogWrFP6NxuF5MHv7Dj56fqx8=
-----END PUBLIC KEY-----'
SIGNING_AVAILABLE=0
REPO="derekzacharias/clanker-guard-agent"
DEFAULT_BASE="https://github.com/${REPO}/releases/download"
VERSION="${CLANKER_GUARD_VERSION:-}"
BASE_URL="${CLANKER_GUARD_BASE_URL:-$DEFAULT_BASE}"
BIN_DIR="${CLANKER_GUARD_BIN_DIR:-}"
RUN_SCAN=0
REPORT_SCAN=0
SERVER=""
ENROLL_TOKEN=""
NO_SCAN=0
WATCH=0
SERVICE=1

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --base-url) BASE_URL="${2:?--base-url needs a value}"; shift 2 ;;
    --bin-dir) BIN_DIR="${2:?--bin-dir needs a value}"; shift 2 ;;
    --scan) RUN_SCAN=1; shift ;;
    --no-path) NO_PATH=1; shift ;;
    --server) SERVER="${2:?--server needs a value}"; shift 2 ;;
    --enroll-token) ENROLL_TOKEN="${2:?--enroll-token needs a value}"; shift 2 ;;
    --no-scan) NO_SCAN=1; shift ;;
    --watch) WATCH=1; shift ;;
    --auto-update) AUTO_UPDATE=1; shift ;;
    --pull-intel) PULL_INTEL=1; shift ;;
    --no-service) SERVICE=0; shift ;;
    --yes) shift ;;
    -h|--help)
      # Print the leading comment block without hard-coding line numbers, so
      # adding a prerequisite line cannot truncate the help output.
      awk 'NR > 1 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
      exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; exit 3 ;;
  esac
done

require_curl() {
  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to install clanker-guard-agent; install curl and re-run" >&2
    echo "       Debian/Ubuntu: sudo apt-get install curl · RHEL/Fedora: sudo dnf install curl · macOS: brew install curl" >&2
    exit 3
  fi
}

agent_config_path() {
  # Mirrors internal/vuln/agent.ConfigPath so `service install` watches the same
  # file `enroll` just wrote.
  if [ -n "${CLANKER_GUARD_AGENT_CONFIG:-}" ]; then
    printf '%s' "$CLANKER_GUARD_AGENT_CONFIG"
    return
  fi
  printf '%s' "${XDG_CONFIG_HOME:-$HOME/.config}/clanker-guard/agent.json"
}

AGENT_CONFIG="$(agent_config_path)"

# Updating an already-enrolled endpoint without --server must restart the
# service so the new binary takes effect without a reboot or logout.
service_restart_needed() {
  [ -z "$SERVER" ] && [ "$SERVICE" = "1" ] && [ "$WATCH" = "0" ] && [ -f "$AGENT_CONFIG" ]
}

# download, verify, install + enroll? + service? + done
STAGE_TOTAL=4
[ -n "$SERVER" ] && STAGE_TOTAL=$((STAGE_TOTAL + 1))
{ [ -n "$SERVER" ] && [ "$SERVICE" = "1" ] && [ "$WATCH" = "0" ]; } && STAGE_TOTAL=$((STAGE_TOTAL + 1))
if service_restart_needed; then
  STAGE_TOTAL=$((STAGE_TOTAL + 1))
fi

if [ -z "$VERSION" ]; then
  echo "error: --version is required (or set CLANKER_GUARD_VERSION)" >&2
  echo "       releases: https://github.com/${REPO}/releases" >&2
  exit 3
fi

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  *) echo "error: unsupported operating system: $(uname -s) (Windows: use install-agent.ps1)" >&2; exit 3 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) echo "error: unsupported architecture: $(uname -m)" >&2; exit 3 ;;
esac

# curl is a hard prerequisite: check it before creating directories or writing
# any file so a missing tool fails the preflight and leaves the host untouched.
require_curl

ARTIFACT="clanker-guard-agent_${OS}_${ARCH}"
if [ -n "$VERSION" ] && [ "$BASE_URL" = "$DEFAULT_BASE" ]; then
  URL_BASE="${BASE_URL}/v${VERSION}"
else
  URL_BASE="${BASE_URL}"
fi

if [ -z "$BIN_DIR" ]; then
  if [ -w /usr/local/bin ] 2>/dev/null; then
    BIN_DIR=/usr/local/bin
  else
    BIN_DIR="$HOME/.local/bin"
  fi
fi
mkdir -p "$BIN_DIR"

TMPDIR_GUARD="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_GUARD"' EXIT

verify_manifest_signature() {
  local dir="$1"
  if [ ! -s "$dir/SHA256SUMS" ]; then
    echo "error: this release publishes no SHA256SUMS manifest; refusing to install" >&2
    return 3
  fi
  if [ ! -s "$dir/SHA256SUMS.sig" ]; then
    echo "error: this release publishes no SHA256SUMS.sig; refusing to install an unsigned release" >&2
    return 3
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "error: openssl is required to verify the release signature; refusing to install" >&2
    return 3
  fi
  printf '%s\n' "$SIGNING_PUBKEY" > "$dir/.signing.pub"
  if ! openssl pkeyutl -verify -pubin -inkey "$dir/.signing.pub" -rawin \
      -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1; then
    echo "error: SHA256SUMS signature does not match the pinned release key; refusing to install" >&2
    return 3
  fi
  echo "verified release signature (Ed25519)"
  return 0
}

# Staged progress: every step prints [n/6] so an admin always knows what is
# happening and what comes next. The download shows a live progress bar when
# running on a terminal and stays silent for scripted use.
STAGE=0
stage() {
  STAGE=$((STAGE + 1))
  printf '[%d/%d] %s
' "$STAGE" "$STAGE_TOTAL" "$1"
}

fetch() {
  local url="$1" dest="$2"
  case "$url" in
    https://*) ;;
    *)
      echo "error: release downloads require HTTPS; refusing $url" >&2
      return 3 ;;
  esac
  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to download the agent; install curl and re-run" >&2
    return 3
  fi
  if [ -t 2 ]; then
    # Interactive: show a progress bar. Never pass an empty optional
    # argument to curl — it reads an empty string as a URL. There is no
    # plain-HTTP or protocol-downgrade retry here by design.
    curl -fL --progress-bar --proto '=https' --tlsv1.2 -o "$dest" "$url"
  else
    curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url"
  fi
}

verify() {
  local artifact="$1" sums="$2" name="$3"
  local expected actual
  expected="$(awk -v n="$name" '$2 == n {print $1}' "$sums" | head -n1)"
  if [ -z "$expected" ]; then
    echo "error: no checksum found for ${name}; refusing to install" >&2
    exit 3
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$artifact" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$artifact" | awk '{print $1}')"
  fi
  if [ "$expected" != "$actual" ]; then
    echo "error: SHA-256 mismatch for ${name}" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    echo "refusing to install a corrupted or tampered artifact" >&2
    exit 3
  fi
  echo "verified SHA-256 ${actual}"
}

echo "clanker-guard-agent ${VERSION} (${OS}/${ARCH})"
stage "downloading the agent (${URL_BASE}/${ARTIFACT})"
fetch "${URL_BASE}/${ARTIFACT}" "$TMPDIR_GUARD/$ARTIFACT"
stage "verifying the signed release manifest"
# The signed aggregate manifest is the only source of truth. There is no
# unsigned manifest or per-artifact checksum fallback: a compromised origin or
# mirror must not be able to swap the artifact and its checksum together.
if ! fetch "${URL_BASE}/SHA256SUMS" "$TMPDIR_GUARD/SHA256SUMS"; then
  echo "error: could not download the signed SHA256SUMS manifest for ${VERSION}; refusing to install" >&2
  exit 3
fi
if ! fetch "${URL_BASE}/SHA256SUMS.sig" "$TMPDIR_GUARD/SHA256SUMS.sig"; then
  echo "error: this release has no SHA256SUMS.sig signature; refusing to install" >&2
  exit 3
fi
verify_manifest_signature "$TMPDIR_GUARD" || exit 3
verify "$TMPDIR_GUARD/$ARTIFACT" "$TMPDIR_GUARD/SHA256SUMS" "$ARTIFACT"

stage "installing to $BIN_DIR"
install -m 0755 "$TMPDIR_GUARD/$ARTIFACT" "$BIN_DIR/clanker-guard-agent"
ln -sf clanker-guard-agent "$BIN_DIR/cgagent"
echo "installed: $BIN_DIR/clanker-guard-agent"
echo "shortcut: cgagent (same as clanker-guard-agent)"
"$BIN_DIR/clanker-guard-agent" version

case "$PATH" in
  *"$BIN_DIR"*) ;;
  *)
    # The bin dir is not on the current PATH; add it to the shell startup files
    # so plain `clanker-guard-agent ...` works in future shells. The export is
    # guarded by grep so reinstalls and updates never duplicate the line.
    if [ "${NO_PATH:-0}" != "1" ]; then
      line="export PATH=\"$BIN_DIR:\$PATH\"  # clanker-guard-agent"
      changed=0
      # .profile is created if absent: login shells read it on every system.
      for rc in "$HOME/.profile"; do
        grep -qF "$line" "$rc" 2>/dev/null || { printf '%s\n' "$line" >> "$rc"; changed=1; }
      done
      # Interactive non-login shells read these instead; only touch files the
      # user already has so nothing unexpected is created.
      for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
        [ -f "$rc" ] || continue
        grep -qF "$line" "$rc" 2>/dev/null || { printf '%s\n' "$line" >> "$rc"; changed=1; }
      done
      if [ "$changed" = "1" ]; then
        echo "added $BIN_DIR to your shell startup files (open a new shell to pick it up)"
      fi
    else
      echo "note: $BIN_DIR is not on your PATH (--no-path); use the full path or add it yourself"
    fi
    ;;
esac

if [ -n "$SERVER" ]; then
  if [ -z "$ENROLL_TOKEN" ]; then
    echo "error: --server needs --enroll-token (Settings → Agents shows both)" >&2
    exit 3
  fi
  echo
  stage "enrolling with ${SERVER}"
  echo "  findings and status will be sent to that server only; nothing to a third party"
  "$BIN_DIR/clanker-guard-agent" enroll --server "$SERVER" --enroll-token "$ENROLL_TOKEN" ${AUTO_UPDATE:+--auto-update} ${PULL_INTEL:+--pull-intel} || {
    echo "error: enrollment failed; the agent is installed but not reporting" >&2
    exit 4
  }
  REPORT_SCAN=1
fi

echo
echo "Next steps:"
echo "  cgagent scan --local --format json --output findings.json"
echo "  cgagent feeds update --with-osv   # enables offline scans"
echo "  cgagent status                    # enrollment + server"
echo "  cgagent uninstall --yes           # remove binary, config and cache"

if [ "$RUN_SCAN" = "1" ] || { [ "$REPORT_SCAN" = "1" ] && [ "$NO_SCAN" = "0" ]; }; then
  echo
  if [ "$REPORT_SCAN" = "1" ]; then
    echo "running: clanker-guard-agent scan --local   (reports to ${SERVER})"
  else
    echo "running: clanker-guard-agent scan --local"
  fi
  # Keep the scan's exit code for the no-watch path, but do not let findings (2)
  # or reduced coverage (4) look like an install failure when we continue below.
  set +e
  "$BIN_DIR/clanker-guard-agent" scan --local
  SCAN_CODE=$?
  set -e
  # Only stop here when nothing else was asked for. The service install below is
  # the default, so exiting on "not --watch" used to skip it entirely and leave
  # an endpoint that reports once and then goes dark.
  if [ "$WATCH" = "0" ] && [ "$SERVICE" = "0" ]; then
    exit "$SCAN_CODE"
  fi
fi

if [ "$WATCH" = "1" ]; then
  if [ "$REPORT_SCAN" = "0" ]; then
    echo "error: --watch needs --server and --enroll-token (the agent must be enrolled to receive scans)" >&2
    exit 3
  fi
  echo
  echo "staying available: clanker-guard-agent watch (foreground)"
  exec "$BIN_DIR/clanker-guard-agent" watch
fi

SERVICE_FAILED=0
if [ "$SERVICE" = "1" ] && [ "$WATCH" = "0" ]; then
  if [ "$REPORT_SCAN" = "1" ]; then
    # Installing the service is what makes the endpoint stay reachable; asking an
    # operator to write a unit file is exactly the kind of work this avoids.
    echo
    stage "installing the background service"
    if "$BIN_DIR/clanker-guard-agent" service install --config "$AGENT_CONFIG"; then
      echo "  the endpoint will report as online while the service runs"
    else
      echo "error: the agent is enrolled, but the background service could not be installed" >&2
      echo "  run: $BIN_DIR/clanker-guard-agent service install --config \"$AGENT_CONFIG\"" >&2
      SERVICE_FAILED=1
    fi
  elif service_restart_needed; then
    # Updating an already-enrolled endpoint must make the new binary live now,
    # not at the next reboot. `service install` rewrites the unit/plist/task
    # and restarts it on the updated executable.
    echo
    stage "restarting the background service on ${VERSION}"
    if "$BIN_DIR/clanker-guard-agent" service install --config "$AGENT_CONFIG"; then
      echo "  service restarted; the endpoint will report version ${VERSION} without a reboot"
    else
      echo "error: ${VERSION} is installed, but the background service did not restart" >&2
      echo "  run: $BIN_DIR/clanker-guard-agent service install --config \"$AGENT_CONFIG\"" >&2
      SERVICE_FAILED=1
    fi
  else
    echo
    echo "note: no background service installed (not enrolled); this endpoint is local-only" >&2
    echo "      until you enroll it with --server URL --enroll-token TOKEN" >&2
  fi
elif [ "$SERVICE" = "0" ]; then
  echo
  echo "note: no service installed (--no-service); this endpoint is reachable only while" >&2
  echo "      you run: $BIN_DIR/clanker-guard-agent watch" >&2
fi

echo
stage "installation complete"
echo "  The dashboard shows this endpoint after its first check-in, usually"
echo "  within a minute. Watch progress any time with:"
echo "    clanker-guard-agent logs"

# A failed service restart on an update is not a scan outcome: the new binary
# is on disk but the endpoint is still running the old build or is offline.
if [ "$SERVICE_FAILED" = "1" ]; then
  exit 4
fi

# Findings (2) and reduced coverage (4) are scan outcomes, not install failures,
# but the exit code must still carry them for scripted callers.
exit "${SCAN_CODE:-0}"
