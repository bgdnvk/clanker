# Agent v0.4.18 release candidate

Built 2026-12-15 from `feature/guard-reliability` after the reliability fixes
(including Windows installer/watcher changes from `d820904`, watcher liveness
locking, bounded foreground scans and the scoped-evidence server work).

## Candidate artifacts

`./scripts/build-agent-release.sh 0.4.18 dist/v0.4.18` produced:

- `clanker-guard-agent_{linux,darwin}_{amd64,arm64}`
- `clanker-guard-agent_windows_{amd64,arm64}.exe`
- per-artifact `.sha256` files, `SHA256SUMS`, `install-agent.sh`,
  `install-agent.ps1`, `uninstall-agent.sh`

Validation performed:

- `sha256sum -c SHA256SUMS` — all artifacts **OK**.
- `clanker-guard-agent_linux_amd64 --version` — `clanker-guard-agent 0.4.18`.
- `file` confirms ELF (statically linked), Mach-O arm64 and PE32+ Windows
  binaries were produced.
- The build script printed the expected unsigned warning because
  `CLANKER_GUARD_SIGNING_KEY` was not set in this environment. **Do not publish
  unsigned artifacts**: the release installer verifies `SHA256SUMS.sig`
  against its pinned Ed25519 key.

## Upgrade compatibility check (v0.4.17 -> v0.4.18)

Performed against a disposable local server (`/tmp`, loopback only, removed
after):

1. Downloaded and checksum-verified the published `v0.4.17` Linux amd64
   artifact.
2. Enrolled it with a fresh single-use enrollment token; server returned
   agent id `AGT-33123060c83b`.
3. Recorded config SHA-256 `5486ae59...5a1c0` and `status`/`test-connection`
   (`credential: ACCEPTED`).
4. Replaced only the binary with the `v0.4.18` candidate and re-ran against
   the same config.
5. Result: `Agent Version: 0.4.18`, same Agent ID `AGT-33123060c83b`, same
   config SHA-256, `credential: ACCEPTED`; `watch` connects as the same identity.

This demonstrates config preservation, identity preservation and enrollment
continuity across the upgrade. The Windows service/installer path is covered by
the new native Windows CI job (`scripts/install-agent.test.ps1` and Windows Go
tests); manual validation on a disposable Windows host remains a release gate.

## Publish and roll-out (after gates and authorization)

1. Rebuild with the release signing key:
   `CLANKER_GUARD_SIGNING_KEY=<path> ./scripts/build-agent-release.sh 0.4.18 dist/v0.4.18`
   and verify `SHA256SUMS.sig`.
2. Publish a `v0.4.18` release on `derekzacharias/clanker-guard-agent` with the
   binary/installer assets, `.sha256` files, `SHA256SUMS` and `SHA256SUMS.sig`.
3. Update the server's `CLANKER_GUARD_RELEASE_BASE` to the `v0.4.18` release
   base (redeploy via `scripts/deploy-docker4.sh` only after all gates pass).
4. Verify `/api/agents` advertises `0.4.18` and that agents self-update (or
   reinstall) to `0.4.18`; confirm `agent doctor`/`status` and heartbeat.

## Rollback

- Keep the previous release (`v0.4.17`) published. Point
  `CLANKER_GUARD_RELEASE_BASE` back to `v0.4.17` and redeploy the server; or
  reinstall the `v0.4.17` binary over the agent binary. Agent configuration,
  identity and enroll credential are preserved across binary swaps (verified
  above). Server-side scoped completeness ensures incomplete/old evidence can
  never produce false remediation resolutions during a mixed-version rollout.
