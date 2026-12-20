#!/usr/bin/env python3
"""Take a verified, owner-only snapshot of the Clanker Guard SQLite database.

VACUUM INTO produces a consistent database even while the server is running.
The snapshot is built inside a private 0700 temporary directory, chmodded 0600
before it is exposed, then verified with PRAGMA integrity_check and linked into
place so an existing backup is never overwritten.

Usage:
  backup-intel.py --db /path/intel.db --out-dir /path/backups [--prefix pre-0.15.61]
Prints the absolute path of the verified backup on stdout.
"""
import argparse
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--prefix", default="intel")
    args = ap.parse_args()

    db = os.path.abspath(args.db)
    out_dir = os.path.abspath(args.out_dir)
    if not os.path.isfile(db):
        print(f"error: database not found: {db}", file=sys.stderr)
        return 2
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    final = os.path.join(out_dir, f"{args.prefix}-{stamp}.db")
    if os.path.exists(final):
        print(f"error: backup already exists: {final}", file=sys.stderr)
        return 2

    tmpdir = tempfile.mkdtemp(prefix=".backup-", dir=out_dir)
    os.chmod(tmpdir, 0o700)
    tmp = os.path.join(tmpdir, "snapshot.db")
    try:
        src = sqlite3.connect(db, timeout=30.0)
        try:
            src.execute("PRAGMA busy_timeout=30000")
            src.execute("VACUUM INTO ?", (tmp,))
        finally:
            src.close()
        os.chmod(tmp, 0o600)

        check = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
        try:
            row = check.execute("PRAGMA integrity_check").fetchone()
            if not row or row[0] != "ok":
                print(f"error: backup failed integrity_check: {row}", file=sys.stderr)
                return 3
        finally:
            check.close()

        # Link into place: fails if another backup with the same name exists and
        # keeps the final path 0600 from the moment it appears.
        os.link(tmp, final)
        os.chmod(final, 0o600)
        print(final)
        return 0
    finally:
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
