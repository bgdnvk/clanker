# Endpoint evidence: next steps and tasks

Re-baselined 2026-12-15 against `feature/guard-reliability` (commit range
`40b60da..` PR #2). Original branch note: branch `fix/endpoint-report-evidence`
at `1e2529b`, base `feature/vuln-subsystem` at `cdda4836`.

Status definitions: **Complete and verified** = implementation + automated test
executed and passing; **Implemented but requiring validation** = code/tests
exist but the final release gate has not been observed green yet;
**Partially implemented** = some paths covered; **Incomplete** = not done;
**Blocked** = needs unavailable environment/access; **Deferred** = P3 backlog.

## Blocker tasks

| ID | Task | Acceptance | Status |
| --- | --- | --- | --- |
| T1 | Triage the four failing CI jobs on the reviewed commit: govulncheck, gosec (41 findings), npm audit (high), container build (UI step added here). | All four green; no check disabled, no threshold lowered; any suppression justified in writing. | **Implemented but requiring validation.** Go 1.27.5 + updated deps (govulncheck/Trivy), vitest 5.1.2 (npm audit 0), gosec 0 findings with 39 documented narrow `#nosec` dispositions (`docs/quality/GOSEC-DISPOSITIONS.md`). Awaiting final CI/Security run. |
| T2 | Get CI running on this branch (draft PR or branch trigger). Needs your go-ahead. | CI results recorded against `1e2529b`. | **Complete and verified** for trigger coverage: `ci.yml` and `security.yml` trigger on `feature/**`, PRs to master and manual dispatch; PR #2 runs them. |
| T3 | Replay, transient-retry and lost-acknowledgement tests for the watcher-to-server handoff: dropped check-in, HTTP 503 at each handoff, lost completion response, restart between upload and completion, duplicate delivery, delayed replay. | One durable report and one terminal outcome after recovery; no success from an obsolete attempt. | **Partially implemented / implemented requiring validation.** Durable queue + retry + 503 recovery and identity/revocation isolation tests exist in `cmd/clanker-guard-agent/delivery_regression_test.go` and `endpoint_task_test.go`; exhaustive matrix not fully enumerated. |
| T4 | Browser readback: endpoint scan, Findings button, open report, export. Check and fix the early return in `web/e2e/scans.spec.ts` first. | Playwright passes against the deterministic fixture in CI. | **Complete and verified locally (Chromium), CI pending.** `scans.spec.ts` now enrolls its own endpoint (no early return); `endpoint-workflow.spec.ts` covers queued/running/done/failed/partial/empty/missing, Findings navigation, report readback and JSON export; `0.4.18` Playwright CI job runs all browsers. |
| T5 | Positive test through the real assessment engine on offline fixtures. The current watcher test injects the scan result. | Exact finding identity, evidence and affected status; no duplicates; visible in report, findings view and export. | **Complete and verified.** `TestEndpointOfflineInventoryThroughReportReadback` runs `scan.Run` over offline os-release/dpkg fixtures and reads the finding back through server report storage. |

## Correctness items

| ID | Task | Acceptance | Status |
| --- | --- | --- | --- |
| T6 | Multi-asset window: one report for host A followed by 201 for host B drops A from the 200-row window (`dataset.go`). The tie in the per-host query is fixed (`jobs.go`). | A stays visible with its date; counts agree across summary, history, details and export. | **Complete and verified.** `dataset.go` uses `WalkRunSummaries` independent of the 200-row activity window; `TestQuietHostSurvivesFleetHistoryLimits` covers it. |
| T7 | Scoped completeness: one incomplete check (for example the Windows Update Agent) currently blocks every resolution in the report. | A Windows update gap blocks only Windows update resolutions; application resolutions still work. | **Complete and verified.** `internal/vuln/model/evidence_scope.go`, `scan/scan.go`, `report/report.go`, `remediate/store.go`, `api/remediation.go`, `api/dataset.go`; tests in `scan/endpoint_evidence_test.go` and `api/scoped_completeness_test.go`. |
| T8 | Run history and its UI show completeness and reasons. Run summaries carry no completeness yet. | Partial runs labelled as partial in history and exports. | **Implemented but requiring validation.** `RunSummary` carries `complete`/`incomplete_reasons`; `Scans.tsx` and `Reports.tsx` render labels/reasons; report view shows the incomplete banner. Browser history-row assertion is covered indirectly by T4 fixture; no dedicated history-row e2e. |
| T9 | Pending-record isolation through the watcher: two enrollments in one directory (naming fixed; the flow is untested). | Each identity flushes only its own queue. | **Complete and verified.** `TestWatcherLockAndEnrollmentIsolation`, `TestQueuePathSeparatesIdentitiesSharingADirectory`, `TestTaskDeliveryRecoversOnReconnect`. |
| T10 | Snapshot compatibility: an old-schema snapshot is adopted for up to 24 hours after restart. | Old-schema snapshots are never adopted; rebuild or refusal is recorded. | **Complete and verified.** `TestSnapshotDoesNotAdoptIncompatibleDatabase`; snapshot format user_version checked in `intsnapshot.go`. |
| T11 | Delta and manual verification under the scoped verdict (after T7). The verification gate is in place. | A test for each path. | **Complete and verified.** `TestDeltaAppliesOnlyCompleteScopes`, `TestScopedAbsencesOnlyMoveCompleteEvidence`, `TestManualVerificationRejectsMissingScope`, `TestScopedPartialReportPreservesPositiveFindings`; legacy fallback tests in `scan/endpoint_evidence_test.go`. |
| T12 | Component tests for Overview and New Scan rendering. The pure logic is tested; the rendering is not. | Unknown, clear and open posture, and each batch state, rendered in tests. | **Complete and verified.** `web/src/test/overview.test.tsx`, `newscan.test.tsx`, `posture.test.ts`, `endpoint-scan.test.tsx`, `endpoint-batch.test.ts`, `capabilities.test.tsx`; full web unit suite 136 tests. |
| T13 | Flake: `TestScheduledIntelligenceSyncRunsWhenDue` failed once under full-suite load. Use a fake clock. | Stable across 20 consecutive full-suite runs. | **Complete and verified.** Deterministic sync WaitGroup + explicit completion; due/not-due/disabled/cancel/failure/duplicate tests in `syncapi_test.go`; passed 20 consecutive runs and `-race`. |
| T14 | Link each row of the assurance matrix to its test. | Every row names a passing test. | **Partially implemented.** New scoped/endpoint rows reference test files; full assurance-matrix row-to-test audit remains open. |

## Decisions and environment

| ID | Item | Status |
| --- | --- | --- |
| D1 | Roll out agents before the server. | **Partially resolved.** Scoped completeness prevents incomplete evidence from producing false resolutions; endpoint tasks still fail closed on incomplete coverage. Agent `v0.4.18` candidate built; rollout pending validation and authorization. |
| D2 | Publishing an agent release and deploying the server to docker4. | **Server deployed historically (0.15.51).** New agent release candidate `v0.4.18` built; publish/rollout gated on final validation. |
| D3 | Disposable Windows and Linux VMs for end-to-end checks. | **Blocked.** No vulnerable Windows snapshot or Linux vulnerable VM available for manual VM validation; native Windows CI job covers installer/watcher/agent tests, not a live vulnerable host. |
| D4 | Absent completeness shows "unknown" (current behaviour). Confirm, or choose a warning-only mode for old agents. | **Decided:** retain conservative unknown/blocked behaviour; never infer completeness from absence. |

## Suggested order

T2/T1 verified by CI, then T4/T8 final browser coverage, T14 matrix links, then
D1/D2 release rollout once Windows/Linux manual validation environments are
available.
