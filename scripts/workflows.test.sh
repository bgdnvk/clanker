#!/usr/bin/env bash
# Validate CI/release governance: every remote action is pinned to a commit SHA,
# tool installs use fixed versions, the race job exists, and the release pipeline
# signs/attests artifacts with an SBOM.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0
ok() { PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; exit 1; }

python3 - "$ROOT" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
workflows = sorted((root / ".github/workflows").glob("*.yml"))
assert workflows, "no workflows found"
sha_re = re.compile(r"@[0-9a-f]{40}(?:\s|$)")
for wf in workflows:
    text = wf.read_text()
    if "@latest" in text:
        raise SystemExit(f"{wf}: floating @latest reference")
    for line in text.splitlines():
        if "uses:" in line and "@" in line:
            ref = line.strip().split("uses:", 1)[1].strip().split("#", 1)[0].strip()
            if ref.startswith("./"):
                continue
            if not sha_re.search(ref):
                raise SystemExit(f"{wf}: action is not pinned to a commit SHA: {line.strip()}")
ci = (root / ".github/workflows/ci.yml").read_text()
assert "Race detector (Guard)" in ci, "race detector job missing"
assert "go test -race" in ci, "race detector command missing"
assert "check-docs-consistency.sh" in ci, "docs/version consistency gate missing from CI"
for target in ["goos: linux", "goos: windows", "goos: darwin"]:
    assert target in ci, f"build matrix missing {target}"
sec = (root / ".github/workflows/security.yml").read_text()
assert "cron:" in sec, "security workflow has no scheduled baseline run"
assert "govulncheck@v" in sec and "gosec@v" in sec, "security tools are not version-pinned"
assert "./internal/securefile/..." in sec and "./internal/secretbox/..." in sec, "gosec scope does not include secure file/secret packages"
rel = (root / ".github/workflows/release.yml").read_text()
for needle in ["cosign sign-blob", "cosign sign --yes", "attest-build-provenance", "anchore/sbom-action", "gh release create", "scripts/check-branch-protection.sh"]:
    assert needle in rel, f"release workflow missing {needle}"
print("workflow governance checks passed")
PY
ok

grep -q 'Race detector (Guard)' "$ROOT/scripts/check-branch-protection.sh" || fail "branch protection check omits race job"
grep -q 'Read model fleet-scale harness' "$ROOT/scripts/check-branch-protection.sh" || fail "branch protection check omits scale gate"
ok
grep -q 'restore' "$ROOT/docs/DEPLOYMENT.md" || fail "deployment docs missing restore drill"
ok
echo "${PASS} workflow governance checks passed"
