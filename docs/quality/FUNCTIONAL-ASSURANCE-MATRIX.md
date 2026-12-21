# Functional Assurance Matrix

Authoritative record of Clanker Guard capability status. A capability is
marked **Verified working** only with test evidence; live-data evidence means
validation ran against the production database copy or real systems, not
fixtures alone.

Baseline: branch `feature/vuln-subsystem` @ 99e8b33, server v0.15.20, agent
v0.3.2. Environment: docker4.test.intra (server), windows11clankertest,
ubuntu2204clankertest (endpoints), local Docker.

| Section | Capability | Expected behavior | Actual behavior | Test evidence | Status | Priority |
|---|---|---|---|---|---|---|
| Detection — Linux | dpkg/rpm/apk inventory + distro advisory correlation | Vulnerable builds flagged; backports respected; fixed builds clean | Matches; 323 confirmed findings on ubuntu2204clankertest with vendor-enumerated builds, fully-patched host correctly reported | unit tests + live report | Verified working | — |
| Detection — Linux | Backport / foreign-build handling | Upstream-only ranges downgraded; foreign builds flagged | Downgrade + needs_investigation paths present | assess unit tests | Verified working | — |
| Detection — Windows OS | Multi-source: installed build/UBR vs MSRC CVRF FixedBuild, installed updates (HotFix/CBS/DISM/WUA history), WUA missing-update cross-check with supersedence | Vulnerable builds detected without WUA; patched builds clean with evidence; conflicts and exclusions documented; failed/stale evidence cannot resolve findings | Live test endpoint build 22631.6199: 2,873 findings, exact expected set, 0 missing/extra, 33 KB5068865 CVEs excluded patched; controlled pre-KB build 6060: 2,906 exact expected (+33 KB5068865 CVEs); lifecycle reopen/remediate verified on isolated server | assess/msrc/inventory/scan/api tests + live baseline + controlled real-MS​​RC replay + Playwright diagnostics | Verified working (live LCU removal blocked by Windows servicing on VM; see docs/quality/WINDOWS-VULNERABILITY-DETECTION.md) | — |
| Detection — Windows apps | Registry/MSI/AppX/winget inventory → NVD correlation | Installed apps evaluated, findings confirmed | Registry collection silently empty since v0.2.5 (PowerShell return-in-pipeline bug) — FIXED v0.3.1; VM revalidation pending | Firefox-96 unit test vs real NVD criteria; live rescan pending | Working with limitations | P1 (pending VM rescan) |
| Detection — Network | Scope-gated discovery, fingerprinting, NVD correlation | Authorized targets scanned; distro builds not falsely confirmed | Implemented; B-015 regression test present | scope/netscan tests | Verified working | — |
| Detection — Container | `--image` assessment | Vulnerable packages in images detected | alpine:3.17 → musl CVE-2025-26519 (confirmed, real); alpine:3.20 → musl CVE-2026-107891 (real per Alpine tracker) | live Docker scans | Verified working | — |
| Detection — SBOM | CycloneDX/SPDX/manifests | Components correlated via purl | Implemented + fixture tests | sbom tests | Verified working | — |
| Intelligence — NVD | Full population, incremental sync, retries, last-known-good | Dataset imported and preserved across failures | 1,884,352 dictionary + 433,382 CVE records populated on server; transient stream resets retried; drift tolerated | live sync history + nvd tests | Verified working | — |
| Intelligence — KEV/EPSS | Download, import, freshness | Fresh on schedule | 1,808 KEV + 413,901 EPSS on server | live data + tests | Verified working | — |
| Intelligence — MSRC | Monthly advisory import incl. FixedBuild/restart/supersedence; incremental history (24 months default, 132 max); scan-time refresh | Fixed-build CVRF metadata available for build correlation and KB→CVE mapping | 24 docs / 27,509 CVEs / 148,136 fixes imported; live build correlation exact | msrc tests + live sync | Verified working | — |
| Intelligence — status UI | Live per-source status, progress, history, controls | Real progress, duplicate prevention, cancel | Implemented and deployed; real byte/record progress | api + vitest | Verified working | — |
| Intelligence — snapshot pull | Agents pull verified dataset from server | One verified download replaces local cache | Implemented v0.3.2; hash+integrity+atomic swap tested | agent tests | Verified working | — |
| Lifecycle — rescan verification | Missing findings move to pending verification; complete reports only | Was DEAD CODE (no caller) — FIXED 99e8b33; incomplete reports immune | new api tests | Verified working | — |
| Lifecycle — reopening | Reappearance reopens from resolved AND pending_verification/applied | Was stuck for pending_verification — FIXED 99e8b33 | remediate + api tests | Verified working | — |
| Lifecycle — scan job honesty | Incomplete scans not shown as completed | Was JobDone with errors — FIXED 99e8b33 (failed + reason + report link) | api test | Verified working | — |
| Data continuity | Overview/asset/finding numbers reconcile | Equal under equivalent filters | Cross-checked against production DB copy | live-data audit test | Verified working | — |
| Agents — enrollment/reporting | Identity, replay protection, re-enrollment, revocation | Implemented; re-enrollment credential shortcut secured | fleet tests | Verified working | — |
| Agents — self-update | Signed, pinned-origin updates | Implemented v0.3.0; signature+SHA-256 enforced | agent tests | Verified working | — |
| Security | Auth/RBAC, agent token isolation, secret redaction, snapshot filtering | Credentials never leak through responses/history | snapshot excludes settings/agents/runs; key redaction tests | Verified working | — |
| E2E — browser | Playwright journeys, console/network error gate | Suite runs green | run log | See defect register | — |

## Defect register

| # | Defect | Root cause | Fix | Regression test | Status |
|---|---|---|---|---|---|
| D-1 | Windows registry inventory empty since v0.2.5 | PowerShell `return` inside ForEach-Object exits the whole script | script rewritten with Where-Object; empty result now warns | inventory test pins no-pipeline-return | Fixed (v0.3.1); VM revalidation pending |
| D-2 | Rescan verification never wired | ReconcileAbsences had no production caller | reconcileReport reconciles absences for complete reports only | api lifecycle test | Fixed |
| D-3 | Reappearance stuck in pending_verification | Reopen condition missed post-detection states | reopen from pending_verification/applied | api lifecycle test | Fixed |
| D-4 | Incomplete scans shown as completed jobs | JobDone set regardless of Incomplete | JobFailed + reason, report link kept | api test | Fixed |
| D-5 | Full NVD population died on transient stream resets / live-total drift | no body-read retry; strict total check on unfiltered pass | decode retries; drift tolerated for unfiltered | nvd tests | Fixed |
| D-6 | Dictionary sync 10x slow + SQLITE_BUSY | 2k pages, per-row COUNT, 5s busy timeout | 10k pages, INSERT OR IGNORE counting, 30s timeout | nvd tests + live run | Fixed |
| D-7 | AI probe 502 on reasoning models | max_tokens=8 leaves no room for final answer | 512-token probe + diagnostics + error surfaced | aihub test | Fixed |
| D-8 | Agent binary + DB backups committed to history | git add -A swept build artifacts | history rewritten; .gitignore rules | — | Fixed |
| D-9 | Ubuntu "needs evaluation" tracker rows enumerated as confirmed by OSV | vendor data ambiguity; engine follows enumeration | documented limitation; no code change | — | Accepted (documented) |
| D-10 | E2E harness served a stale server binary (bin/clanker) | no build step in the harness | harness now builds the fixture; bin/clanker rebuilt as part of test prep | full-suite rerun | Fixed |
| D-11 | E2E specs depended on the developer's live cache | fixture was "whatever is in the cache" | deterministic fixture DB (openclaw + guard-desktop, 3 findings, fresh feeds); E2E_SOURCE_CACHE override kept | smoke/assets/overview/vulnerabilities green on fixture | Fixed |
| D-12 | Overview took 8.4s per request | COUNT(*) over multi-million-row NVD tables in feed status | history-total based counts + memoized status view (0.3s) | live measurement | Fixed |
| D-13 | E2E specs described the pre-V2 interface | UI redesign landed without spec updates | reconciled headings, disclosures, metric tiles, analyst panel, nav labels, severity legend, fixture data | 112/124 browser specs green | Fixed; 12 remaining (reports download event, keyboard filter, login cross-site) — final wave |
| D-14 | Ask Guard crashed on improvement questions | backend returned null citations; frontend read .length | empty array instead of null | ask e2e + probe | Fixed |
| D-15 | Settings page a11y: icon-only buttons + low-on-soft contrast | chevron without aria-label; light-theme green too light | aria-labels + 24px targets + darker low token | axe spec green on settings/overview/asset-detail | Fixed |

## Release gates

- [x] Go unit/integration suite green
- [x] Web vitest suite green (115)
- [ ] Playwright full suite green (112/124 passing; remaining: reports software-export download event, keyboard filter spec, one login cross-site spec — tracked as the final reconciliation wave)
- [x] Container detection validated on real images
- [ ] Windows app detection validated on the real VM after v0.3.2 reinstall (BLOCKED on VM rescan)
- [ ] Windows vulnerable-OS state validated (BLOCKED: no unpatched Windows snapshot available)
- [ ] Linux vulnerable-state validation (BLOCKED: ubuntu2204clankertest SSH closed; patched-state validated)

## Endpoint task evidence (branch fix/endpoint-report-evidence)

Verified by automated tests on this branch (offline; no live endpoints, caches or credentials):

- A task succeeds only with a stored, same-endpoint report that declares complete coverage (`api`: `TestCompleteDoneRequiresAStoredCompleteReport`, `TestEndpointScanRoundTrip` as the refusal case).
- A queued task that no agent claimed cannot be completed; a late outcome from an obsolete claim is refused (`api`, `fleet`: `TestCompleteRejectsTasksThatWereNeverClaimed`, `TestLateOutcomeFromAnObsoleteAttemptIsRefused`).
- The watcher task handler, API, store and readback run together: a complete scan succeeds with its finding visible; an incomplete scan is kept as partial evidence, fails with its reasons and stays visible (`cmd/clanker-guard-agent`: `TestWatcherTaskSucceedsOnlyWithAStoredCompleteReport`). The scan result is injected; the assessment engine is not run in this test.
- A report id belongs to the endpoint that produced it (`intel`: `TestSaveRunRefusesToOverwriteAnotherHost`).
- Latest-report and latest-task ordering is deterministic on ties (`intel`, `fleet`).
- Intelligence snapshots keep source table definitions and accept later writes (`api`: `TestSnapshotSupportsLaterWrites`).
- An interrupted snapshot install restores the previous dataset; endpoint-local run history survives an install (`agent`: `TestPullIntelRestoresThePreviousDatasetWhenInstallFails`, `TestPullIntelKeepsLocalRunHistory`).
- Two enrollments in one directory keep separate pending queues (`agent`: `TestQueuePathSeparatesIdentitiesSharingADirectory`).
- An incomplete report cannot resolve findings; undeclared coverage cannot reconcile absences; verification needs a complete assessment (`scan`, `api`).
- Overview never shows an all-clear when remediation status is unknown or disagrees (`web`: `posture.test.ts`); New Scan says Finished only when every requested endpoint is done (`web`: `endpoint-batch.test.ts`).
- The container CI job builds the UI before the image (`.github/workflows/security.yml`, checked by parsing the YAML; not run in CI).

Not verified on this branch:

- Replay handling, transient-error retries, lost acknowledgements and retry exhaustion beyond the attempt rules above.
- Browser readback of a report, and the Playwright suites.
- Run-history display of completeness.
- Scoped coverage: one incomplete check currently makes the whole report incomplete for resolutions, which is conservative.
- govulncheck, gosec and the npm audit steps in CI, which fail on the reviewed commit. Not triaged to fixes in this branch.

---

## Release candidate baseline — 2026-12-15 (`feature/guard-reliability`, PR #2)

The original baseline above (server v0.15.20, agent v0.3.2) is preserved for
history. Current candidate changes and verification:

- Server capabilities consolidated in one authoritative map
  (`internal/vuln/api/api.go`) with API and UI regression tests
  (`internal/vuln/api/api_test.go`, `web/src/test/capabilities.test.tsx`).
- Scoped evidence completeness implemented across scan/report/delta/remediation
  (`internal/vuln/model/evidence_scope.go`, `internal/vuln/scan/scan.go`,
  `internal/vuln/report/report.go`, `internal/vuln/remediate/store.go`,
  `internal/vuln/api/remediation.go`) with regression tests in
  `internal/vuln/scan/endpoint_evidence_test.go` and
  `internal/vuln/api/scoped_completeness_test.go`.
- Endpoint browser workflow coverage added in
  `web/e2e/endpoint-workflow.spec.ts` (queued/running/done/failed/partial/empty,
  Findings navigation, report readback/export); silent early return removed from
  `web/e2e/scans.spec.ts`; Findings action restored in `NewScan.tsx`.
- CI/security workflows now cover Go lint/tests, full guard suite, native Windows
  installer + Go tests, web build/type/unit/audit, complete Playwright suite per
  browser, govulncheck, gosec and container Trivy. gosec dispositions are in
  `docs/quality/GOSEC-DISPOSITIONS.md`.
- Toolchain: Go 1.27.5; updated x/net, x/crypto, x/text, gRPC, pgx, OpenTelemetry,
  AWS SDK and go-jose; Vitest 5.1.2 with zero npm audit findings.
- Agent release `v0.4.22` built, signed with the pinned Ed25519 key and
  published. Live validation completed on `ubuntu2204clankertest` (SSH),
  `windows11clankertest` and `windows11clankertestvuln` (WinRM): v0.4.17 ->
  v0.4.22 upgrades verified signature/checksum, preserved agent identities
  (`AGT-71b17943236d`, `AGT-f976db340194`, `AGT-15b2ce8c58e1`), running services
  and connected heartbeats. Linux and patched Windows scans exit 0 with complete
  evidence. Windows watcher liveness verified by stopping/restarting the
  scheduled task. Details in `docs/quality/AGENT-0.4.22-RELEASE.md`.

### Release gates (candidate)

- [x] Go unit/integration tests (`./internal/vuln/... ./cmd/clanker-guard-agent`) — local pass
- [x] Web unit tests — 136 passed (local)
- [x] TypeScript check + production build — passed (local)
- [x] gosec — 0 issues (local + CI)
- [x] govulncheck — CI pass
- [x] Trivy container scan — CI pass with Go 1.27.5 and go-jose 4.1.9
- [x] Playwright full suite — Chromium, Firefox and WebKit all pass in CI (run 49654646361); legacy 112/124 baseline superseded
- [x] Native Windows CI tests — PowerShell installer and Windows agent/watcher/service tests pass in CI
- [x] govulncheck / gosec / npm audit — all pass in CI/Security run 49654646419
- [x] Windows live validation — Windows 11 Pro 23H2 test VMs upgraded to v0.4.22 over WinRM; watcher liveness and patched scan verified
- [x] Linux live validation — Ubuntu 22.04.5 test VM upgraded to v0.4.22 over SSH; complete scan and clean install verified
- [x] Agent release signing/publication — v0.4.22 signed (raw + SSHSIG), checksums verified and published
- [x] Server deployment — docker4 clanker-guard:0.15.65 with release base v0.4.29; public + local health verified; agent 0.4.29 published and runtime fixes validated (historical 0.15.56/v0.4.25 entry retained in release notes)
- [x] Windows Appx normalization/remediation fix — fuzzy vendor-prefix false positive fixed; live rescan has 0 CredDialogHost/CVE-2020-16009 findings (`docs/quality/AGENT-0.4.25-RELEASE.md`)
- [x] Windows headless watcher — no Windows Terminal/PowerShell window left after install/upgrade; scheduled task uses `conhost --headless`; v0.4.24 published and live-validated (`docs/quality/AGENT-0.4.24-RELEASE.md`)
