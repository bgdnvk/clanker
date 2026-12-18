# Agent v0.4.24 — headless Windows watcher (no leftover terminal window)

Released 2026-12-18:
<https://github.com/derekzacharias/clanker-guard-agent/releases/tag/v0.4.24>

This release fixes the visible Windows Terminal/PowerShell window left behind
after installing the agent on Windows 11.

## Root cause

The Windows logon scheduled task launched `clanker-guard-agent.exe watch`
directly. On Windows 11 the default terminal application is Windows Terminal,
so Task Scheduler's console launch appeared as a visible Windows Terminal window
titled with the agent executable path and stayed open for the watcher's whole
lifetime. The watcher's `ShowWindow(GetConsoleWindow())` hide call works for a
classic console host but cannot hide a Windows Terminal window.

## Changes

- Launch the Windows watcher through `conhost.exe --headless` from:
  - the logon scheduled task,
  - the Startup-folder fallback shortcut,
  - the detached service fallback start, and
  - the auto-update watcher restart.
  The watcher and its PowerShell inventory children share a hidden console
  instead of a visible terminal window.
- `service stop` and `service uninstall` now terminate the watcher process
  explicitly after `schtasks /End` stops the headless console host, matching on
  the `watch` command and exact config path, and wait for the watcher lock to
  clear. `service restart` cleanly replaces the watcher.
- `install-agent.ps1` refreshes an existing installed service registration when
  upgrading an already-enrolled endpoint without `-Server`, so older direct-exe
  scheduled tasks migrate to the headless launch. `-NoService` and fresh
  installs are unchanged.
- `install-agent.test.ps1` isolates `%APPDATA%` from any agent on the test host
  so the 12 PowerShell installer checks stay deterministic.

`v0.4.23` was published first with the binary and headless fixes; `v0.4.24`
supersedes it and adds the installer upgrade refresh.

## Verification

- Signed release manifest verified against the pinned Ed25519 key: raw
  `SHA256SUMS.sig` and `SHA256SUMS.sshsig` both valid; `sha256sum -c` clean.
- PowerShell regression suite: `12 Windows installer checks passed` on Windows
  11.
- Windows 11 Pro 23H2 lab VMs (`windows11clankertest`, `windows11clankertestvuln`)
  upgraded with the official v0.4.24 installer over WinRM:
  - agent identities preserved (`AGT-f976db340194`, `AGT-15b2ce8c58e1`),
    `agent.json` SHA-256 unchanged before/after;
  - scheduled task action now `"C:\Windows\System32\conhost.exe" --headless
    "...clanker-guard-agent.exe" watch --config "...agent.json"`;
  - the old watcher-owned Windows Terminal process disappeared on upgrade and
    no new Windows Terminal process started with the watcher; only the
    pre-existing operator terminal windows remained;
  - `service status` reports `installed: true, enabled: true, running: true`;
  - on `windows11clankertest`: `service stop` → no watcher process and
    `running: false`; `service start` → fresh watcher PID `running: true`;
    `service restart` → another fresh PID `running: true`, with no agent
    terminal window.
- Ubuntu 22.04.5 (`ubuntu2204clankertest`, SSH): upgraded to 0.4.24 preserving
  identity `AGT-71b17943236d`; service restarted and active; running 0.4.24.
- Local Go tests: `go test ./internal/vuln/service ./internal/vuln/agent
  ./cmd/clanker-guard-agent` pass; gosec 0 issues on the changed packages.
- **Server deployment:** docker4 `clanker-guard:0.15.53` deployed with
  `CLANKER_GUARD_RELEASE_BASE=https://github.com/derekzacharias/clanker-guard-agent/releases/download/v0.4.24`.
  Local and public `https://clanker.securenetworks.cloud/api/health` report
  version `0.15.53`; all three lab agents reconnected reporting version
  `0.4.24`.

## Rollback

Previous signed agent releases remain published (`v0.4.22` and older).
Previous server image `clanker-guard:0.15.52` remains on docker4.
