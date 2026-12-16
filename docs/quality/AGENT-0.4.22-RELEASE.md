# Agent v0.4.22 release and live endpoint validation

Released 2026-12-16: <https://github.com/derekzacharias/clanker-guard-agent/releases/tag/v0.4.22>

Built from `feature/guard-reliability` (includes `d820904` Windows installer /
watcher liveness / bounded foreground scan changes, NVD product index, and the
scoped-evidence server work). The release contains 18 assets for linux/darwin
(amd64/arm64) and windows (amd64/arm64), per-artifact `.sha256` files,
`SHA256SUMS`, `SHA256SUMS.sig` (raw Ed25519), `SHA256SUMS.sshsig` (SSHSIG for
Windows), installers and uninstaller.

## Signing and integrity

- `CLANKER_GUARD_SIGNING_KEY` was available at
  `~/.config/clanker-guard/signing/agent-signing.key`; its public half matches
  the key pinned in `scripts/install-agent.sh` and `scripts/install-agent.ps1`.
- `openssl pkeyutl -verify` verifies `SHA256SUMS.sig` with the pinned key.
- `ssh-keygen -Y verify` verifies `SHA256SUMS.sshsig` with the pinned SSH
  Ed25519 public key.
- `sha256sum -c SHA256SUMS` passes for all 15 artifacts/manifests.
- v0.4.18, v0.4.19, v0.4.20 and v0.4.21 were intermediate candidates; live
  validation found and fixed the issues below, so **v0.4.22 is the final
  release**.

## Defects found during live validation and fixed

1. **Windows installer did not verify the signed manifest.** It trusted only
   the per-artifact `.sha256`. The release build now emits `SHA256SUMS.sshsig`
   from the same pinned Ed25519 key, and `install-agent.ps1` verifies it with
   Windows' built-in OpenSSH `ssh-keygen` before trusting any checksum. Bad or
   missing signatures fail closed. Regression fixture: `scripts/testdata/` and
   `scripts/install-agent.test.ps1` (12 checks, valid accepted + tampered
   rejected).
2. **`service install` reported `running=false` after a successful start.**
   `schtasks /Run` returns before the watcher opens its per-config lock, and
   Windows liveness now reads that lock. Install waits up to 2 seconds for the
   lock before reporting status; unit test `TestWindowsScheduledTaskInstallWaitsForWatcherLock`.
3. **Upgrading with an old cache broke scanning and repeatedly scanned 2 GB tables.**
   Existing caches predate the advisory, KEV/EPSS/sync-state, NVD and MSRC
   primary keys, so `ON CONFLICT(...)` failed with "does not match any PRIMARY
   KEY or UNIQUE constraint" (Linux scan exited 4 with `cache write failed`),
   and old `nvd_cpes`/`nvd_cves` lacked lookup indexes, causing repeated full
   scans of the 2.2 GB cache. Added in-place unique-key migrations, restoring
   the NVD lookup keys before assessment and migrating MSRC tables too;
   deduplication runs only when duplicate rows actually exist. Regression tests:
   `TestOpenStoreMigratesLegacyAdvisoryKeys`,
   `TestEnsureSchemaMigratesLegacyKeyTables` (NVD and MSRC),
   `TestWindowsScheduledTaskInstallWaitsForWatcherLock`.

## Live validation performed

Hosts used (disposable lab VMs, all powered on in vCenter):
`ubuntu2204clankertest` (192.168.65.10, SSH),
`Windows11ClankerTest` (192.168.65.15, WinRM/VMware guest ops) and
`Windows11ClankerTestVuln` (192.168.65.18, WinRM/VMware guest ops).

### Ubuntu 22.04.5 — `ubuntu2204clankertest`

- Upgraded from **0.4.17 -> 0.4.18 -> 0.4.19 -> 0.4.20 -> 0.4.21 -> 0.4.22** with the published
  official installer over SSH. Every install verified Ed25519 release
  signature and SHA-256 before installing.
- Identity preserved across all upgrades: `AGT-71b17943236d`,
  server `https://clanker.securenetworks.cloud`, host unchanged.
- Final state: `clanker-guard-agent 0.4.22`, `systemctl --user is-active`
  = active, watch loop running, status `RUNNING / Connected / HEALTHY`.
- Scan after legacy cache migration: exit 0, `complete=true`, all evidence scopes
  complete, 607 packages, 227 findings (223 actionable), uploaded report
  `SCAN-20261216T042355Z-f808e541`.
- Clean install into an isolated temp bin dir (`--bin-dir ... --no-service
  --no-scan --no-path`) verified signature, SHA-256 and version `0.4.22`.

### Windows 11 Pro 23H2 — `windows11clankertest`

- Upgraded from **0.4.17 -> 0.4.18 -> 0.4.19 -> 0.4.20 -> 0.4.21 -> 0.4.22** with the published
  Windows installer over WinRM. Installer printed `verified release signature
  (Ed25519 SSHSIG)` and matching SHA-256 on each install.
- Identity preserved: `AGT-f976db340194`, config server/host unchanged.
- Final state: `clanker-guard-agent 0.4.22`, scheduled task `clanker-guard-agent`
  Running, status `RUNNING / Connected / HEALTHY` immediately after install.
- Watcher liveness test: stopped the scheduled task with a fresh heartbeat ->
  status `STOPPED` / `INSTALLED BUT STOPPED` (stale heartbeat did not mask the
  stopped watcher); restarted -> `RUNNING / HEALTHY` with a new watcher process.
- Scan: exit 0, `complete=true`, scopes packages/applications/windows_updates
  complete, 109 packages, 18 findings (0 actionable, 2 KEV), uploaded report
  `SCAN-20261216T042558Z-64dd951a`.
- Clean install into an isolated temp bin dir verified SSHSIG signature,
  SHA-256 and version `0.4.22`.

### Windows 11 Pro 23H2 vulnerable — `windows11clankertestvuln`

- Upgraded from 0.4.17 to 0.4.22 with the official installer over WinRM;
  signature/checksum verified, identity `AGT-15b2ce8c58e1` preserved, task
  Running, status `RUNNING / Connected / HEALTHY`.
- After the legacy NVD/MSRC migrations, scan completed in seconds: exit 0,
  `complete=true`, packages/applications/windows_updates all complete,
  109 packages, 354 findings (6 KEV), uploaded report
  `SCAN-20261216T045251Z-7f2ec6fa`.
- Final v0.4.22 scans on the other two VMs also exited 0 with complete
  evidence (Ubuntu: 227 findings; patched Windows: 18 findings, 2 KEV).

## Server deployment and agent reconnect

- Server `clanker-guard:0.15.52` deployed to docker4 with
  `CLANKER_GUARD_RELEASE_BASE=https://github.com/derekzacharias/clanker-guard-agent/releases/download/v0.4.22`.
  Health verified inside the container and at
  `https://clanker.securenetworks.cloud/api/health` (`version: 0.15.52`).
- All three lab agents reconnected within 30 seconds of the restart:
  `Windows11ClankerTestVuln`, `windows11clankertest`, `ubuntu2204clankertest`
  all reporting version `0.4.22`, state `idle`, with fresh `last_seen`.

## Rollback

- Keep the previous release (`v0.4.17`) published. Point
  `CLANKER_GUARD_RELEASE_BASE` back to `v0.4.17` and redeploy the server, or
  reinstall the old binary over the agent binary. Agent configuration, identity
  and enrollment credential survive binary swaps (verified live above).
- Server-side scoped completeness ensures old/incomplete evidence cannot produce
  false remediation resolutions during a mixed-version rollout.
