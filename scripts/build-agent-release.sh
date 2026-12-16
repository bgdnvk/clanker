#!/usr/bin/env bash
# Build clanker-guard-agent release artifacts plus SHA-256 checksums.
#
#   ./scripts/build-agent-release.sh <version> [output-dir]
#
# Produces, for each supported platform:
#   clanker-guard-agent_<os>_<arch>[.exe]
#   clanker-guard-agent_<os>_<arch>[.exe].sha256
# plus install-agent.sh / install-agent.ps1 and SHA256SUMS, which is exactly the
# layout the installers expect.
set -euo pipefail

VERSION="${1:?usage: build-agent-release.sh <version> [output-dir]}"
OUT="${2:-dist/v${VERSION}}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$OUT"

PLATFORMS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/amd64"
  "darwin/arm64"
  "windows/amd64"
  "windows/arm64"
)

for platform in "${PLATFORMS[@]}"; do
  os="${platform%/*}"
  arch="${platform#*/}"
  name="clanker-guard-agent_${os}_${arch}"
  [ "$os" = "windows" ] && name="${name}.exe"
  echo "building ${name}"
  (
    cd "$ROOT"
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
      go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X github.com/bgdnvk/clanker/internal/vuln/agent.currentVersion=${VERSION}" \
      -o "$OUT/$name" ./cmd/clanker-guard-agent
  )
  (
    cd "$OUT"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$name" > "$name.sha256"
    else
      shasum -a 256 "$name" > "$name.sha256"
    fi
  )
done

cp "$ROOT/scripts/install-agent.sh" "$OUT/install-agent.sh"
cp "$ROOT/scripts/install-agent.ps1" "$OUT/install-agent.ps1"
cp "$ROOT/scripts/uninstall-agent.sh" "$OUT/uninstall-agent.sh"
(
  cd "$OUT"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum clanker-guard-agent_* install-agent.sh install-agent.ps1 uninstall-agent.sh > SHA256SUMS
  else
    shasum -a 256 clanker-guard-agent_* install-agent.sh install-agent.ps1 uninstall-agent.sh > SHA256SUMS
  fi
)
# Sign the checksum manifest with Ed25519 when a signing key is configured.
# The installer verifies this against a pinned public key, so a compromised
# release origin cannot swap both the artifact and its checksum.
if [ -n "${CLANKER_GUARD_SIGNING_KEY:-}" ]; then
  if [ ! -f "$CLANKER_GUARD_SIGNING_KEY" ]; then
    echo "error: CLANKER_GUARD_SIGNING_KEY=$CLANKER_GUARD_SIGNING_KEY does not exist" >&2
    exit 3
  fi
  ( cd "$OUT" && openssl pkeyutl -sign -inkey "$CLANKER_GUARD_SIGNING_KEY" -rawin \
      -in SHA256SUMS -out SHA256SUMS.sig )
  echo "signed SHA256SUMS -> SHA256SUMS.sig"
  # Windows PowerShell 5.1 cannot verify raw Ed25519 signatures, but Windows 10/11
  # ships ssh-keygen. Emit a standard SSHSIG over the same manifest with the same
  # pinned Ed25519 key so the PowerShell installer can verify it before trusting
  # the checksum manifest.
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "error: ssh-keygen is required to emit the Windows SSHSIG manifest" >&2
    exit 3
  fi
  if ! python3 -c 'import cryptography' >/dev/null 2>&1; then
    echo "error: python3 with cryptography is required to export the signing key for SSHSIG" >&2
    exit 3
  fi
  ssh_sig_dir="$(mktemp -d)"
  python3 - "$CLANKER_GUARD_SIGNING_KEY" "$ssh_sig_dir/key" <<'PY'
import sys
from cryptography.hazmat.primitives import serialization
key = serialization.load_pem_private_key(open(sys.argv[1], "rb").read(), password=None)
pem = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.OpenSSH,
    serialization.NoEncryption(),
)
with open(sys.argv[2], "wb") as f:
    f.write(pem)
PY
  chmod 600 "$ssh_sig_dir/key"
  cp "$OUT/SHA256SUMS" "$ssh_sig_dir/SHA256SUMS"
  ( cd "$ssh_sig_dir" && ssh-keygen -Y sign -f key -n clanker-guard SHA256SUMS >/dev/null )
  cp "$ssh_sig_dir/SHA256SUMS.sig" "$OUT/SHA256SUMS.sshsig"
  rm -rf "$ssh_sig_dir"
  echo "signed SHA256SUMS -> SHA256SUMS.sshsig"
else
  echo "warning: CLANKER_GUARD_SIGNING_KEY not set; artifacts are unsigned (SHA-256 only)" >&2
fi

echo
echo "artifacts in $OUT"
ls -1 "$OUT"
