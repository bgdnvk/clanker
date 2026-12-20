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
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --allow-dirty --skip-tests --version 9.9.9 --release-base "$BASE" 2>&1)" ||
  fail "default dry-run failed: $out"
printf '%s' "$out" | grep -q -- "-p 127.0.0.1:8787:8787" || fail "default publish is not loopback: $out"
ok

# 2. Non-loopback publish requires explicit acknowledgement.
set +e
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --allow-dirty --skip-tests --version 9.9.9 --release-base "$BASE" --publish-addr 0.0.0.0 2>&1)"
code=$?
set -e
[ "$code" -ne 0 ] || fail "public plain-HTTP bind was accepted without opt-in"
printf '%s' "$out" | grep -q "refusing to publish plain HTTP beyond loopback" || fail "missing refusal message: $out"
ok

# 3. Explicit acknowledgement still allows a non-loopback bind (dry-run only).
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --allow-dirty --skip-tests --version 9.9.9 --release-base "$BASE" \
  --publish-addr 0.0.0.0 --allow-insecure-public-listen 2>&1)" || fail "opt-in dry-run failed: $out"
printf '%s' "$out" | grep -q -- "-p 0.0.0.0:8787:8787" || fail "opt-in public bind missing: $out"
ok

# 4. Default version comes from the tracked VERSION file.
want_version="$(tr -d '[:space:]' < "$ROOT/VERSION")"
out="$(bash "$ROOT/scripts/deploy-docker4.sh" --dry-run --allow-dirty --skip-tests --release-base "$BASE" 2>&1)" ||
  fail "default-version dry-run failed: $out"
printf '%s' "$out" | grep -q "clanker-guard:${want_version}" || fail "default version does not use VERSION file: $out"
ok

# 5. Dirty worktrees are refused unless --allow-dirty is explicit.
REPO="$TMP/repo"
mkdir -p "$REPO/scripts" "$REPO/web"
cp "$ROOT/scripts/deploy-docker4.sh" "$REPO/scripts/deploy-docker4.sh"
cp "$ROOT/VERSION" "$REPO/VERSION"
git -C "$REPO" init -q
git -C "$REPO" config user.email test@example.invalid
git -C "$REPO" config user.name test
git -C "$REPO" add scripts/deploy-docker4.sh VERSION
git -C "$REPO" commit -q -m initial
touch "$REPO/wip.txt"
set +e
out="$(bash "$REPO/scripts/deploy-docker4.sh" --dry-run --skip-tests --release-base "$BASE" 2>&1)"
code=$?
set -e
[ "$code" -ne 0 ] || fail "dirty worktree was deployed without --allow-dirty"
printf '%s' "$out" | grep -q "refusing to deploy a dirty working tree" || fail "missing dirty-tree refusal: $out"
ok
out="$(bash "$REPO/scripts/deploy-docker4.sh" --dry-run --allow-dirty --skip-tests --release-base "$BASE" 2>&1)" ||
  fail "--allow-dirty dry-run failed: $out"
printf '%s' "$out" | grep -q "backup-intel.py" || fail "dry-run does not take a pre-deploy backup: $out"
printf '%s' "$out" | grep -q "scp.*backup-intel.py.*docker4.test.intra" || fail "deploy does not ship backup-intel.py to the host: $out"
printf '%s' "$out" | grep -q "dirty" || fail "dry-run does not mark dirty image tag: $out"
ok

# 6. Backup script creates a verified 0600 snapshot that opens with intact data.
DB="$TMP/intel.db"
python3 - "$DB" <<'PYSEED'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
c.execute("INSERT INTO settings VALUES ('keep', 'value')")
c.commit(); c.close()
PYSEED
BACKUP_OUT="$(python3 "$ROOT/scripts/backup-intel.py" --db "$DB" --out-dir "$TMP/backups" --prefix pre-test)" ||
  fail "backup-intel.py failed"
[ -n "$BACKUP_OUT" ] || fail "backup script printed no path"
[ "$(stat -c '%a' "$BACKUP_OUT" 2>/dev/null || stat -f '%Lp' "$BACKUP_OUT")" = "600" ] || fail "backup mode is not 600: $BACKUP_OUT"
python3 - "$BACKUP_OUT" <<'PYVERIFY' || fail "backup did not contain intact data"
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert c.execute("SELECT v FROM settings WHERE k='keep'").fetchone()[0] == "value"
c.close()
PYVERIFY
if python3 "$ROOT/scripts/backup-intel.py" --db "$TMP/missing.db" --out-dir "$TMP/backups" >/dev/null 2>&1; then
  fail "backup script accepted a missing database"
fi
ok

echo "${PASS} deploy exposure checks passed"
