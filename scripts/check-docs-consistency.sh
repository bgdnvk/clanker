#!/usr/bin/env bash
# Offline documentation/version consistency gate.
# Run with: bash scripts/check-docs-consistency.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
FAIL=0
fail() { echo "error: $*" >&2; FAIL=1; }

server="$(tr -d '[:space:]' < VERSION)"
agent="$(tr -d '[:space:]' < AGENT_VERSION)"
[[ "$server" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "VERSION is not semver: $server"
[[ "$agent" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "AGENT_VERSION is not semver: $agent"

openapi_version="$(awk '/^info:/{ininfo=1} ininfo && /^  version:/{print $2; exit}' docs/openapi.yaml || true)"
[ "$openapi_version" = "$server" ] || fail "docs/openapi.yaml version ($openapi_version) != VERSION ($server)"

grep -q '//go:embed VERSION' main.go || fail "main.go does not embed VERSION as the authoritative CLI version"
pkg_version="$(python3 -c 'import json; print(json.load(open("web/package.json"))["version"])' 2>/dev/null || true)"
[ "$pkg_version" = "$server" ] || fail "web/package.json version ($pkg_version) != VERSION ($server)"
lock_versions="$(python3 - <<'PY' 2>/dev/null || true
import json
d=json.load(open('web/package-lock.json'))
print(d.get('version',''), d.get('packages',{}).get('',{}).get('version',''))
PY
)"
for v in $lock_versions; do
  [ "$v" = "$server" ] || fail "web/package-lock.json root version ($v) != VERSION ($server)"
done

# Current operational docs must not point at the obsolete repository path or
# legacy v0.1 installer tags; historical release notes under docs/quality are
# deliberately excluded.
docs=(README.md docs/*.md)
if grep -nE 'bgdnvk/clanker/releases/download|releases/download/v0\.1\.[0-9]' "${docs[@]}" 2>/dev/null; then
  fail "obsolete release URL/tag found in current docs"
fi
if grep -RIn --include='*.md' 'download/v0\.1\.[0-9]' README.md docs 2>/dev/null | grep -v '^docs/quality/'; then
  fail "obsolete install example found in current docs"
fi
for f in README.md docs/DEPLOYMENT.md docs/VULN.md; do
  if [ -f "$f" ]; then
    grep -q "v${agent}" "$f" || fail "$f does not reference the current agent release v${agent}"
  fi
done

# Relative markdown links in current docs must resolve.
if ! python3 - "$server" "$agent" <<'PY'
import pathlib, re, sys
root = pathlib.Path('.')
missing = []
files = [pathlib.Path('README.md')] + sorted(pathlib.Path('docs').glob('*.md'))
for f in files:
    if not f.exists():
        continue
    text = f.read_text(errors='replace')
    for m in re.finditer(r'\[[^\]]*\]\(([^)]+)\)', text):
        target = m.group(1).split('#', 1)[0].strip()
        if not target or target.startswith(('http://', 'https://', 'mailto:', '#')):
            continue
        if target.startswith('/'):
            continue
        p = (f.parent / target).resolve()
        if not p.exists():
            missing.append(f'{f}: {target}')
if missing:
    print('\n'.join(missing), file=sys.stderr)
    sys.exit(1)
PY
then fail "broken relative markdown links in README/docs"; fi

# Guard/agent code formatting must match gofmt; inherited CLI file is checked
# separately with the pinned toolchain (documented in docs/TESTING.md).
if [ -n "$(gofmt -s -l cmd/clanker-guard-agent internal/vuln internal/securefile internal/secretbox 2>/dev/null)" ]; then
  fail "Guard/agent Go files are not gofmt -s formatted"
fi

if [ "$FAIL" != 0 ]; then
  exit 1
fi
echo "documentation and version consistency checks passed (server $server, agent $agent)"
