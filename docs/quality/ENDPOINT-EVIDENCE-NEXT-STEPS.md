# Endpoint evidence: next steps and tasks

Branch `fix/endpoint-report-evidence` at `1e2529b` (pushed). Base `feature/vuln-subsystem` at `cdda4836`.
Not deployed, not released, not merged. No CI runs have started for this branch yet.

Verified locally at `1e2529b`: `go test ./internal/vuln/... ./cmd/...` passes; `gofmt` and `go vet` clean; web type check clean; 128 frontend tests pass.

## Blockers before any release sign-off

| ID | Task | Acceptance | Status |
| --- | --- | --- | --- |
| T1 | Triage the four failing CI jobs on the reviewed commit: govulncheck, gosec (41 findings), npm audit (high), container build (UI step added here). | All four green; no check disabled, no threshold lowered; any suppression justified in writing. | Open |
| T2 | Get CI running on this branch (draft PR or branch trigger). Needs your go-ahead. | CI results recorded against `1e2529b`. | Needs decision |
| T3 | Replay, transient-retry and lost-acknowledgement tests for the watcher-to-server handoff: dropped check-in, HTTP 503 at each handoff, lost completion response, restart between upload and completion, duplicate delivery, delayed replay. | One durable report and one terminal outcome after recovery; no success from an obsolete attempt. | Open |
| T4 | Browser readback: endpoint scan, Findings button, open report, export. Check and fix the early return in `web/e2e/scans.spec.ts` first. | Playwright passes against the deterministic fixture in CI. | Open |
| T5 | Positive test through the real assessment engine on offline fixtures. The current watcher test injects the scan result. | Exact finding identity, evidence and affected status; no duplicates; visible in report, findings view and export. | Open |

## Correctness gaps still open

| ID | Task | Acceptance | Status |
| --- | --- | --- | --- |
| T6 | Multi-asset window: one report for host A followed by 201 for host B drops A from the 200-row window (`dataset.go`). The tie in the per-host query is fixed (`jobs.go`). | A stays visible with its date; counts agree across summary, history, details and export. | Partly done |
| T7 | Scoped completeness: one incomplete check (for example the Windows Update Agent) currently blocks every resolution in the report. | A Windows update gap blocks only Windows update resolutions; application resolutions still work. | Open |
| T8 | Run history and its UI show completeness and reasons. Run summaries carry no completeness yet. | Partial runs labelled as partial in history and exports. | Open |
| T9 | Pending-record isolation through the watcher: two enrollments in one directory (naming fixed; the flow is untested). | Each identity flushes only its own queue. | Open |
| T10 | Snapshot compatibility: an old-schema snapshot is adopted for up to 24 hours after restart. | Old-schema snapshots are never adopted; rebuild or refusal is recorded. | Open |
| T11 | Delta and manual verification under the scoped verdict (after T7). The verification gate is in place. | A test for each path. | Open |
| T12 | Component tests for Overview and New Scan rendering. The pure logic is tested; the rendering is not. | Unknown, clear and open posture, and each batch state, rendered in tests. | Open |
| T13 | Flake: `TestScheduledIntelligenceSyncRunsWhenDue` failed once under full-suite load. Use a fake clock. | Stable across 20 consecutive full-suite runs. | Open |
| T14 | Link each row of the assurance matrix to its test. | Every row names a passing test. | Open |

## Decisions and environment (need you)

| ID | Item | Status |
| --- | --- | --- |
| D1 | Roll out agents before the server. Old agents fail every task ("did not state coverage") once the server changes. | Decision needed |
| D2 | Publishing an agent release and deploying the server to docker4. | Needs your explicit go-ahead |
| D3 | Disposable Windows and Linux VMs for end-to-end checks. The current Windows VM is patched and can't show the vulnerable state. | Waiting for access |
| D4 | Absent completeness shows "unknown" (current behaviour). Confirm, or choose a warning-only mode for old agents. | Decision needed |

## Suggested order

T2 (so CI runs), then T1, T3, T5, T4, T6, T7, T8, T9, T10, T12, T13, T14. Hold D2 until T1 and T3 are done.
