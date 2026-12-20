# Clanker Guard — Engineering Assessment

**Assessment date:** 2026-12-19  
**Repository:** `/home/dzacharias/clanker-guard` (`github.com/derekzacharias/clanker`)  
**Baseline:** branch `feature/windows-fp-and-ticketing`, HEAD `b542f9e` (5 commits ahead of `origin/master` at `0f0fb11`)  
**Mode:** Read-only production-readiness assessment. No application code, commits, branches, pull requests, or issues were created or modified. The only files written are this report and `CLANKER_IMPROVEMENT_BACKLOG.md`.

---

## A. Executive Summary

Clanker Guard is **not production-ready as a fleet vulnerability-management product today**. It is a credible, thoughtfully engineered lab/small-fleet tool with unusually strong test discipline for its size, a sound agent trust model, and careful fail-closed assessment concepts. However, this assessment found **four stop-ship defects** (unsigned Linux agent installs, plain-HTTP deployment and trust of a forged proxy header, a permanently stale NVD verdict cache, and manual intelligence sync that cancels itself), **eleven high-priority correctness, authorization, data-integrity, and scalability defects**, and a **red, unprotected default branch** immediately after the last merge. Several of the most severe issues sit on paths that existing tests do not exercise in production-like conditions.

The current live deployment is server `0.15.57` with agent release `v0.4.25` (per the last live baseline; the agent API requires authentication and was not re-queried in this pass). The local branch contains five unreleased commits: Windows multi-source detection (`db5f87a`), per-asset vulnerability trends (`b542f9e`), provider-driven reasoning controls (`b7c1541`), vendor-neutral ticketing (`502f877`), and the Edge false-positive fix (`9925279`). Those changes are valuable but **unmerged, undeployed, and not exercised by GitHub CI on this branch**. Do not merge or deploy them as-is.

**First thing to do:** treat the P0 set as a stop-ship security/correctness release: make Linux installs fail closed on signed releases, stop publishing plain HTTP on all interfaces and trust forwarded headers only from configured proxies, fix NVD cache invalidation/expiry, and detach manual sync from the HTTP request context. In parallel, protect `master`, stabilise the failing WebKit check, and cut a tested release with a pre-deploy database backup and rollback. Fixing P0/P1 before expanding fleet size or adding features is the shortest path to a defensible production system.

### Verdict at a glance

| Question | Answer |
|---|---|
| Production-ready for a public or untrusted network? | **No.** P0-1, P0-2, P1-3, P1-4, P1-5 must be fixed first. |
| Currently deployed build safe for a controlled lab behind HTTPS/reverse proxy and auth? | **Conditionally.** Use only for small trusted fleets, with backups and manual review; known data/accuracy defects remain. |
| Ready for 10,000 endpoints? | **No.** The dashboard rebuilds fleet state from all stored reports per request on a single-connection SQLite database; there is no load test. |
| Are vulnerability findings trustworthy enough to drive remediation alone? | **Not yet.** The fail-closed design and MSRC/Windows work are strong, but stale cache entries and confirmed matcher/version defects can produce false positives and false negatives. |
| Is the test suite strong? | **Broad and valuable** (677 Go tests, 148 Vitest, 133 Playwright Chromium passes in 8 minutes, race-clean in five core packages), but it did not cover the failure modes behind the P0/P1 defects listed here. |
| Is CI/CD trustworthy as a release gate? | **Not yet.** PR checks are broad, but `master` is unprotected and red after PR #7, workflows use mutable actions/tools, gosec covers only ~18% of Go code, and deployment is manual with no working rollback. |

### Assessment baseline and executed verification

The repository is a large inherited CLI product (`319k` Go lines total) with Guard as a distinct subsystem (`233` Go files / `74,798` lines under `internal/vuln` and `cmd/clanker-guard-agent`). The frontend is `19,781` lines of React/TypeScript. There are 94 Guard Go test files, 33 Vitest files, and 17 Playwright spec files. Recent history is fast and self-merged: 161 commits in the last 90 days, PRs #2–#7 merged 2026-12-16 to 2026-12-18, with PR #1 still open as a draft since 2026-12-13.

Commands run during this assessment (all in `/home/dzacharias/clanker-guard` unless noted):

| Command / check | Result | Notes |
|---|---|---|
| `go test ./internal/vuln/... ./cmd/... -count=1` | **PASS** (exit 0), 30 packages | Includes 677 `Test*` functions. |
| `go test -race ./internal/vuln/agent ./internal/vuln/fleet ./internal/vuln/api ./internal/vuln/trends ./internal/vuln/remediate -count=1` | **PASS** (exit 0) in ~3m14s | `api` took 194.9s under race; not run in CI. |
| `go vet ./...` | **PASS** (exit 0, empty output) | Full repo. |
| `npx vitest run --maxWorkers=2` (web) | **PASS** (exit 0), 33 files / 148 tests | Log: `/tmp/assess-vitest.log`. |
| `npm run build` (web) | **PASS** (exit 0) | `tsc --noEmit` + Vite build; main JS **609.49 kB (177.40 kB gzip)**, CSS **63.19 kB (13.45 kB gzip)**; Vite warned chunk >500 kB. |
| `npm audit` (web) | **0 vulnerabilities** | Log: `/tmp/assess-audit.log`. |
| `npx playwright test --project=chromium` (web) | **PASS** (exit 0), **133 passed, 5 skipped**, 8.0m | 138 Chromium tests across 17 spec files. Skips are fixture-conditional (`test.skip(...)`), not failures. |
| `gosec -exclude=G104 -severity=medium -confidence=medium ./internal/vuln/...` | **0 issues**, 121 files / 47,225 lines, 42 `nosec` | Matches CI gate scope. |
| `gosec -exclude=G104 -severity=medium -confidence=medium ./...` | **271 issues**, 615 files / 259,530 lines, 43 `nosec` | Not CI-gated; inherited CLI dominates. |
| `gofmt -s -l .` | Flags `cmd/security.go` | Inherited CLI file; CI Lint passed on PR #7, so toolchain/version discrepancy needs checking. |
| `govulncheck` | **Not run locally** | Binary not installed (`which govulncheck` empty). CI PR #7 reported success; not rerun on HEAD. |
| Trivy image scan | **Not run locally** | CI PR #7 container scan reported success; not rerun on HEAD. |
| `gh pr view 7 --json statusCheckRollup` | All 13 checks **SUCCESS** on PR branch | Lint, tests, Windows, web, 3 browsers, gosec, govulncheck, Trivy, builds. |
| `gh run list --workflow CI --branch master` / `gh run view 50386699065` | **FAILURE on master after PR #7 merge** | Playwright WebKit failed in `reports.spec.ts:14` (`page.goto("/reports")` timeout 45s); failure artifact downloaded and inspected. Other jobs successful. |
| `gh api repos/derekzacharias/clanker/branches/master/protection` | **HTTP 404 — Branch not protected** | Repo settings: issues disabled, Dependabot security updates disabled, secret scanning + push protection enabled. PR #1 draft open with untriaged failures noted in its body. |
| `curl https://clanker.securenetworks.cloud/api/health` | `{"status":"ok","version":"0.15.57"}` | Docker4 container `clanker-guard:0.15.57` running; public response via Cloudflare shows HTTPS/HSTS/CSP headers. `/api/agents` returns 401 (not queried with auth). |
| `git rev-parse HEAD origin/master master` | `b542f9e`, `0f0fb11`, `dd2ffae` | HEAD is 5 commits ahead of `origin/master`; local `master` ref is stale; current branch has no GitHub CI run. |
| `git status --porcelain` | Clean before deliverables | Pre-existing ignored local binaries only; no app changes made in this pass. |

**Validation limitations:** No load test or failure-injection test was run against production. The live KB5068865 uninstall validation from the previous work remains blocked by the VM image (WUSA exit 87; DISM `0x800f0905`/`CBS_E_NO_ACTIVE_EDITION`), so post-removal behavior rests on controlled replay with real captured inventory and real MSRC data, not a true uninstall. A live GitHub Issues smoke test was not possible because no real token/test repository was available; GitHub ticketing is covered by fake-server Go tests and mocked Playwright tests. Firefox and WebKit were not run locally; CI passed them on PR #7 but WebKit failed on the merged `master` run. Static findings below are code-confirmed unless explicitly marked suspected; findings from the concurrent reviews were independently spot-checked in source.

---

## B. Maturity Scorecard

Scale: 1 = prototype/unsafe, 5 = functional with material gaps, 7 = solid with known manageable gaps, 10 = production-proven and continuously verified. Scores reflect evidence at HEAD `b542f9e` plus the current live deployment, not intention.

| Area | Score | Evidence of strength | Evidence driving the score down |
|---|---:|---|---|
| Reliability & stability | **5 / 10** | Cancellation checks in scan/assessment, idempotent receipt commit, persisted agent sequence/queue, atomic self-update, graceful agent backoff, startup orphan-job cleanup, race-clean core packages. | Manual sync cancels itself (P0-4); receipt and derived state diverge on crash/retry (P1-1); scan cancel race and feed cancel ineffective (P1-9); failed requeue wedges endpoint (P1-9); snapshots swap non-atomically (P2-4); shallow `/api/health` and unsupervised goroutines (P2-6); no load/soak tests. |
| Vulnerability detection accuracy | **5 / 10** | Fail-closed CPE evaluation, vendor-override policy, MSRC `FixedBuild` vs build/UBR analysis with scoped completeness, deterministic finding sorting, EdgeHTML/Chromium lineage fix, strong coverage/limitation reporting. | NVD eval cache never expires/invalidates and bypasses rejected/vendor checks (P0-3); OSV cache ignores `Modified` (P1-6); Edge alias unreachable in candidate retrieval, Windows OS CPE version mismatch, Ubuntu old binaries/Pro gaps, source-label misclassification, lexicographic fixed version (P1-7); RPM caret inverted and MSRC stale/unknown-release fixes (P1-8); container layer parsing (P2-7); residual Edge Update mapping and inconsistent actionable counts (P2-8). |
| Data integrity | **5 / 10** | Atomic receipt transaction, immutable trend snapshots, append-only-style event tables, scoped completeness preventing false remediation, backup via `VACUUM INTO`. | Derived state split from receipt and errors swallowed (P1-1); `finding.Asset` not bound to host allows cross-host remediation changes (P1-2); non-transactional reconciliation/out-of-order reports (P2-1); host uniqueness/case bugs (P2-1); retention deletes referenced runs (P2-4); no schema versioning or tested restore (P2-5); several secrets plaintext (P2-2). |
| Security architecture | **5.5 / 10** | Strong auth core (bcrypt dummy hash, constant-time token, rate limiter, CSRF cookie mutation guard, HttpOnly/SameSite=Strict, epoch invalidation), signed agent self-update, hashed per-agent/single-use enrollment tokens, CSP/nosniff/frame/HSTS headers, RBAC role table, SSRF checks in ticket clients, non-root scratch server image. | Linux installer accepts unsigned releases/HTTP fallback (P0-1); published plain HTTP + untrusted `X-Forwarded-Proto` (P0-2); admin routes fall through to operator (P1-3); AI endpoint can send one provider's key to another host via viewer GET (P1-4); sessions not revocable/token in localStorage (P1-5); plaintext secrets/backup chmod window/webhook SSRF/DNS rebinding/enrollment token in commands (P2-2); audit gaps (P2-3); supply-chain pins and partial gosec scope (P2-9); mTLS/OS keychain unimplemented. |
| UX consistency | **6.5 / 10** | Coherent design system/tokens with light/dark verification, Radix accessibility primitives, skip links/focus handling, honest empty-state wording, strict TypeScript, axe WCAG 2.2 AA checks and responsive screenshots in Playwright, full Chromium suite green. | Ownership/settings/NewScan data-loss or ignored-policy bugs (P1-10); broken URL filters/CTAs, frozen Scans page, hidden incomplete report, Overview zeros on API failure, remediation group/ticketing errors, no destructive confirmations (P2-10); unlabeled inputs, invisible chart focus, custom tab semantics, unguarded storage (P3-3); contract drift and stale UI docs (P2-12/P3-1). |
| Performance & scalability (10–10,000 endpoints) | **2.5 / 10** | Indexed trend query, bounded report upload 32 MB, bounded response activity 200 runs, straightforward local scan microbenchmarks. | Every dashboard request rebuilds a dataset from all run history and report JSON in memory; filtering/sorting/actionable counts happen after full load; single SQLite connection with 30s busy timeout; local scans open another pool; unlimited scan goroutines; retention default 0; live DB ~3.4 GB for 3 endpoints; frontend single 609 kB JS bundle with in-memory client filtering and silent caps; no fleet load tests. |
| Code quality & maintainability | **5 / 10** | Guard packages are reasonably separated and documented; strong comments around invariants; error handling generally explicit in Guard; Go formatting/vet clean in Guard; strict TS with no `any` escapes found; small focused trend modules. | Huge monoliths (`web/src/lib/api.ts` 1,832 lines, `Settings.tsx` 1,065, `handlers.go` 1,710, `NewScan.tsx` 926); hand-written duplicate contracts; no OpenAPI generation; no ESLint; inherited 319k-line multi-product repo with invisible boundary; ad-hoc schema migrations; duplicated permission/actionable-count logic; documented architecture gaps. |
| Testing & QA | **7 / 10** | 677 Go tests across 94 Guard files, 148 Vitest tests, 133 passing Playwright Chromium tests across 17 specs, native Windows installer/agent tests in CI, race-clean five core packages, deterministic fixture, axe + responsive coverage, strong existing regression suite for cancellation/scope/Windows lifecycle. | Critical gaps: manual sync only tested without real HTTP cancellation; cache invalidation/expiry untested; receipt/derived failure not injected; cross-host asset tampering untested; concurrency enrollment/reconcile untested; snapshot crash/retention untested; DB-unavailable/health untested; UI data-loss/URL/secret tests missing; no load test in CI; WebKit flake on master; 5 conditional e2e skips; test counts in docs stale. |
| CI/CD & release engineering | **4 / 10** | Comprehensive PR workflow: lint/vet, Guard tests, native Windows tests + PowerShell installer, full Go tests, web build/Vitest/audit, 3-browser Playwright, Security workflow with govulncheck/gosec/Trivy, concurrency cancellation, PR #7 checks green, immutable versioned Docker image tag, health/login/auth smoke in deploy script. | `master` unprotected and currently failing WebKit after last merge; actions/tools floating (`trivy-action@master`, `@latest`); gosec scans 121/615 files (~18% lines); no race job; no release workflow/signed server image/SBOM/provenance; deploy allows dirty tree, deletes old container before start, manual placeholder rollback, no mandatory backup; unpushed branch with 5 commits has zero CI coverage; docs/versions drift. |
| Development process & documentation | **4 / 10** | Detailed quality docs (`WINDOWS-VULNERABILITY-DETECTION.md`, `ASSET-VULNERABILITY-TRENDS.md`, release notes, functional assurance matrix, gosec dispositions, UX audit), evidence-rich PR titles/descriptions, regular incremental commits. | Stale/contradictory docs and commands (README 0.1.0/0.1.4 agent installs, docs say 0.15.56 while live is 0.15.57, UI bundle/pages/feature claims wrong, BACKLOG says ticketing open though implemented, deployment 0.1.8, 376 kB bundle vs 609 kB actual); version schemes split across web 0.1.0 / server 0.15.57 / agent 0.4.25; issues disabled; draft PR #1 abandoned with untriaged failures; rapid self-merges with no branch protection or external review; no ADRs; two versions of validation evidence (isolated lab vs live) not reconciled. |

**Overall maturity: 4.9 / 10.** The Guard subsystem has strong engineering instincts and unusually good tests, but production readiness is blocked by a small number of high-consequence defects and an architectural read path that does not support the stated fleet ambition.

---

## C. Prioritized Improvement Backlog

The full entries with problem, evidence, root cause, files, fix, benefit, effort, dependencies, risks, acceptance criteria, and regression tests are in **`CLANKER_IMPROVEMENT_BACKLOG.md`**. Summary:

| ID | Priority | Item | Primary impact | Effort |
|---|---|---|---|---:|
| P0-1 | P0 | Make Linux agent installation fail closed on signed releases | Supply-chain RCE prevention | S |
| P0-2 | P0 | Enforce TLS/proxy trust; stop publishing plain HTTP on all interfaces | Credential/session protection | S–M |
| P0-3 | P0 | Fix NVD evaluation cache invalidation and expiry | Detection correctness | S–M |
| P0-4 | P0 | Make manual intelligence sync outlive request and record accurate history | Broken core workflow | S |
| P1-1 | P1 | Make report ingestion/derived state repairable and idempotent | Data integrity | M–L |
| P1-2 | P1 | Bind findings and absence reconciliation to authenticated host | Cross-asset tampering prevention | M |
| P1-3 | P1 | Enforce admin permission on all admin config/policy routes | Authorization | S |
| P1-4 | P1 | Stop AI discovery credential leak/SSRF and viewer GET side effect | Secret protection | M |
| P1-5 | P1 | Revocable sessions, no long-lived admin token in localStorage | Account containment | M |
| P1-6 | P1 | Refresh cached OSV advisories on upstream revision | Detection freshness | S |
| P1-7 | P1 | Fix app/OS matching (Edge candidates, Windows OS CPE, Ubuntu binaries, source labels, fixed-version order) | Accuracy | L |
| P1-8 | P1 | Fix RPM comparison and Windows MSRC release/supersedence semantics | Accuracy | M |
| P1-9 | P1 | Fix scan/task lifecycle races and cancellation correctness | Reliability | M |
| P1-10 | P1 | Fix frontend state-loss bugs (ownership, operations secret, scan defaults) | Data loss/policy enforcement | M |
| P1-11 | P1 | Build scalable read model and load-test baseline for 10–10,000 endpoints | Scalability | XL |
| P2-1 | P2 | Transactional ordered reconciliation and unique normalized fleet hosts | Data integrity | M–L |
| P2-2 | P2 | Harden secrets at rest, file permissions, outbound SSRF/DNS, enrollment tokens | Security hardening | M–L |
| P2-3 | P2 | Complete audit coverage and protect audit integrity | Auditability | M |
| P2-4 | P2 | Atomic snapshot swap/serve, safe retention cleanup, single-flight maintenance/backup mode | Evidence durability | M |
| P2-5 | P2 | Schema versioning, pre-upgrade backup, tested rollback/restore, deploy safety | Upgrade safety | M–L |
| P2-6 | P2 | Readiness checks, background-loop supervision, truthful job/sync status | Operability | S–M |
| P2-7 | P2 | Parse container final filesystem (RPMdb, whiteouts, status.d, dedupe) | Container accuracy | M–L |
| P2-8 | P2 | Unify actionable counts/effective verdicts and fix residual mapping/notes/severity | Consistency/accuracy | M |
| P2-9 | P2 | CI/CD governance, supply-chain pinning, release automation | Release integrity | M–L |
| P2-10 | P2 | Fix remaining UX state/consistency bugs and add destructive confirmations | Usability/trust | M |
| P2-11 | P2 | Complete detection coverage roadmap and disclose limitations | Coverage honesty | L–XL |
| P2-12 | P2 | API/frontend contract drift, request resilience, frontend performance budgets | Maintainability/UX | M |
| P3-1 | P3 | Reconcile documentation, version stamps, stale claims | Documentation trust | S–M |
| P3-2 | P3 | Agent offline queue behavior and protocol compatibility | Edge-case reliability | M |
| P3-3 | P3 | Accessibility/UI resilience and flaky browser test fixes | Accessibility/CI trust | S–M |
| P3-4 | P3 | Operational metrics, tracing, audit export/alerting | Observability | M |
| P3-5 | P3 | Repository/process hygiene (governance, gosec triage, ADRs, repo boundary) | Long-term sustainability | S–M / XL split |

---

## D. Quick Wins

High leverage, low effort; almost all are small enough to land before a stop-ship release. (≥10 required; 18 listed.)

| # | Change | Backlog | Why it matters | Verification |
|---|---|---|---|---|
| 1 | Detach manual sync with `context.WithoutCancel`, cancel via registry only; fix mode/totals | P0-4 | Restores manual "sync now"; one-line root cause | Test through `httptest.NewServer` asserting completion after response close |
| 2 | Require signed manifest in Linux installer; remove unsigned/HTTP fallback; fail unsigned builds | P0-1 | Closes endpoint supply-chain hole | Missing/tampered/unsigned installer tests |
| 3 | Default publish to loopback; honor `X-Forwarded-Proto` only from trusted peers; HSTS only on trusted HTTPS | P0-2 | Stops cleartext/credential risk and header spoofing | Direct vs trusted proxy cookie/HSTS tests; deploy dry-run |
| 4 | Invalidate NVD eval cache on CVE sync/update/rejection and enforce `CacheTTL`; reject-safe cache hits | P0-3 | Stops permanent wrong verdicts | Update/reject/TTL/vendor-override cache tests |
| 5 | Prefix-match `/api/settings/` and `/api/remediation/policy` to `PermAdmin`; add route-role matrix test | P1-3 | Closes operator→admin escalation | Table-driven role test over all routes |
| 6 | Server-side merge/PATCH for ownership or send full record | P1-10 | Stops silent loss of SSH/runbook/classification fields | Round-trip field persistence tests |
| 7 | "Leave blank to keep" secret semantics + validate all settings before write transaction | P1-10 | Stops wiping webhook signing secret; removes partial saves | Secret preserved/cleared tests; invalid input leaves no partial rows |
| 8 | Initialize New Scan from saved policy/offline defaults (or omit fields server-side) | P1-10 | Makes saved policy actually apply | Unit + e2e policy flow test |
| 9 | Read OSV `VulnRef.Modified`; refetch when newer | P1-6 | Prevents stale advisory ranges/fixes | Newer revision changes verdict test |
| 10 | Fail closed on credential file permissions; create backups 0600 from the start | P2-2 | Prevents local secret exposure | Permission/backup mode tests |
| 11 | Add `/api/ready` with `SELECT 1` + schema check; keep `/api/health` liveness | P2-6 | Load balancers/operators can detect broken DB | DB-unavailable test |
| 12 | Wrap maintenance/sync/snapshot goroutines with panic recovery and logged restart | P2-6 | Prevents silent loss of background work | Panic-injection test |
| 13 | Pin GitHub Actions to SHAs and tools to versions; replace `trivy-action@master` | P2-9 | Removes mutable supply-chain input | Workflow lint/review |
| 14 | Add `AbortController` timeout (e.g. 30s/60s) to fetch/download helpers | P2-12 | Prevents UI hanging forever on stalled server | Unit test abort/timeout path |
| 15 | Confirmation dialogs for endpoint revoke/remove, account delete, proposal deploy/rollback, credential delete | P2-10 | Prevents one-click destructive accidents | E2E confirm/cancel flows |
| 16 | Link stored report for failed/incomplete scans and fix contradictory copy | P2-10 | Preserves partial evidence for users | E2E incomplete-scan test |
| 17 | Audit enrollment/token/AI/credential/automation changes and failed logins | P2-3 | Immediate investigation coverage | Endpoint audit assertions |
| 18 | Fix docs install versions/repo URLs and stale UI/Backlog/Matrix claims; add CI doc check | P3-1 | Prevents wrong operator actions | CI doc/version check |

Other near-term small fixes: visible focus on chart hit targets and input labels (P3-3), fleet host lower/trim normalization migration (P2-1), root-cause WebKit `/reports` wait (P3-3), remove `agent_version`/`coverage_notices` contract drift or add fields (P2-12).

---

## E. Systemic Engineering Problems

These are the patterns behind the individual defects. Fixing only the items without changing the patterns will produce new variants.

1. **Two products in one repository with one release identity.** Guard is a small, security-sensitive service embedded in a 319k-line cloud CLI repository carrying unrelated commands, dependencies, and 271 repo-wide gosec findings. The deploy pipeline builds a custom scratch image from an uncommitted generated Dockerfile under `scripts/deploy-docker4.sh`; the guard-specific CI security gate scans only `internal/vuln` (~18% of lines); release artifacts for the agent live in a separate repository (`clanker-guard-agent`) and are published manually; web package version is `0.1.0`, CLI default is `dev`, server is `0.15.57`, agent is `0.4.25`. There is no single release version or ownership boundary, so documentation, SBOM/provenance, branch protection, and security triage all leak across product lines.

2. **Derived state was bolted onto a durable receipt without a transaction or repair contract.** The report receipt/task/agent update is correctly atomic, and trend snapshots are correctly immutable and post-completion. But reconciliation, Windows diagnostics updates, and trend creation happen after commit, errors are logged and dropped, duplicate retries skip derivation, and repair runs only at startup. This is a classic dual-write problem: under crash, timeout, or DB contention the system permanently diverges while reporting the report was accepted. Non-transactional read-modify-write reconciliation and missing per-host ordering make concurrent scans worse. Derived views need an outbox or same-transaction update with idempotent retries and visible failure state.

3. **The read model is a per-request full-history projection.** `buildDataset` walks all run summaries, loads the newest report JSON for every host plus earlier positive reports, builds maps, sorts and filters in memory, then paginates. It runs anew for overview, assets, vulnerabilities, scans, and other handlers. SQLite has one connection with 30s busy timeout while scans open separate pools and write reports, remediation, audit, and progress concurrently. Default retention is unlimited. That design is acceptable for the lab and fundamentally incompatible with 10,000 endpoints. The product needs indexed materialized current-state tables (or a cached projection invalidated transactionally), server-side filtering/pagination, bounded payloads, a production database path for large fleets, and a load-test harness before any 10k claim.

4. **Trust boundaries are implemented unevenly.** The central auth/session/CSRF/RBAC design is stronger than average for this stage, and agent token hashing/replay/identity proof is solid. But route permission matching misses prefix routes; TLS/proxy trust trusts an arbitrary header; outbound URLs (AI discovery, webhook, ticketing) each implement partial SSRF rules; Linux installer trusts unsigned manifests while PowerShell does not; secrets are plaintext in several stores; sessions cannot be revoked; audit coverage is incomplete. Security decisions need central primitives (role table, outbound URL validator/pinned dialer, secret store/file-mode enforcement, signed artifact policy) enforced by tests over every route and workflow.

5. **Detection accuracy depends on caches and heuristics without end-to-end invariants.** The conceptual model is good: fail-closed CPE trees, explicit applicability/confidence, vendor overrides, scoped evidence completeness, Windows build/UBR with MSRC `FixedBuild`, and a real Edge lineage rule. But the NVD evaluation cache ignores TTL/invalidation and skips safety checks; OSV cached entries ignore `Modified`; candidate retrieval does not apply the Edge alias; Windows OS targets ignore concrete release versions; Ubuntu enumeration and Pro/ESM skips; RPM caret inversion; MSRC stale fixes and cross-branch min builds. Each subsystem is locally plausible and fails at its boundary. The remedy is an end-to-end regression corpus per product lineage/ecosystem (including cache lifecycle and multi-source conflicts), not more one-off heuristics.

6. **Background work lacks a lifecycle owner.** Handlers launch goroutines for syncs, feeds, scans, snapshots, and maintenance. Cancellation derives inconsistently from request contexts, feeds use `context.Background()`, cancel state is checked non-atomically, terminal `FinishJob` errors are ignored, requeue failure is forgotten, and loops have no panic recovery or readiness visibility. A single server-owned job supervisor with explicit contexts, state machine, panic recovery, bounded concurrency, and observable status would eliminate a whole class of defects (P0-4, P1-9, P2-6).

7. **Tests validate happy-path handler behavior more than production failure modes.** Coverage breadth is genuinely strong, including native Windows installer tests and browser/a11y/responsive suites. Yet the P0/P1 defects survived because tests called handlers directly instead of through `httptest.NewServer`, never cancelled requests, never killed a process between receipt and derivation, never made a cache entry stale, never sent a cross-host finding asset, never simulated concurrent report/enrollment/scan order, never ran a DB failure, and never tested 10k-scale data. Tests need explicit failure injection, real HTTP server lifecycle, real SQLite concurrency, and load benchmarks in CI/nightly.

8. **Release governance and documentation are informal relative to the security claims.** `master` is unprotected; the last merge left `master` CI red on WebKit; a stale draft PR #1 with untriaged failures remains open; issues and Dependabot security updates are off; actions/tools use mutable `@master`/`@latest`; deploy accepts a dirty tree, removes the old container before starting the new one, and prints a manual placeholder rollback. Docs are detailed but were not updated with code: README installs v0.1.0/0.1.4, docs/VULN says releases live under `bgdnvk/clanker` v0.1.0 and lists implemented features as unimplemented, UI docs promise no endpoint commands/roles and quote a 376 kB bundle, the assurance matrix says 0.15.56 while live is 0.15.57, and testing counts are stale. Fast self-merge with manual release bookkeeping is the process bottleneck, not coding speed.

9. **Frontend/backend contract and UI state are hand-maintained per page.** `api.ts` is a 1,832-line hand-written contract; routes/pages duplicate business definitions of "actionable"; URL state is partly implemented only where someone remembered; forms overwrite fields when they send partial records; fetch has no timeout. Larger files like `Settings.tsx` and `NewScan.tsx` concentrate unrelated concerns. Contract generation/schema tests and shared URL/data-state hooks would prevent many current defects and future drift.

---

## F. Implementation Roadmap

Five phases; each phase ends at a release gate with explicit exit criteria and verification. The phases can overlap by a few days, but do not skip Phase 0/1 gates.

| Phase | Timeframe (indicative) | Primary scope | Exit criteria |
|---|---|---|---|
| **0 — Stop-ship security & broken workflow** | Days 0–7 | P0-1, P0-2, P0-3, P0-4; quick wins 1–4, 11–13; protect `master`; stabilise WebKit test; pre-deploy backup/rollback; audit current unreleased branch | All P0 acceptance criteria met with regression tests; P0 fixes merged via protected `master` with required CI/Security green including race job; unsigned/tampered/HTTP Linux install fails closed; untrusted proxy header ignored; NVD cache invalidation/TTL tests pass; manual sync completes through real HTTP server; master WebKit `/reports` passes repeated runs; deploy smoke for candidate includes verified backup and working rollback; no P0/P1 remains on the release branch. |
| **1 — Access control, data integrity, data-loss fixes** | Weeks 1–3 | P1-1, P1-2, P1-3, P1-4, P1-5, P1-6, P1-9, P1-10; P2-1, P2-3; quick wins 5–10, 17 | Admin role matrix test covers all routes; viewer cannot trigger external model discovery or read audit; all credentials/sessions revocable; crash-injected receipt→derivation repair reproduces zero divergence and visible failures; cross-host finding/absence tamper blocked; remediation reconciliation transactional/ordered; fleet host unique/normalized; ownership/settings/NewScan e2e tests pass; audit coverage tests pass; merged CI all green. |
| **2 — Detection accuracy & evidence durability** | Weeks 3–6 | P1-7, P1-8, P2-4, P2-5, P2-7, P2-8; P2-2; detection regression corpus; update docs/limitations | Accuracy corpus tests pass for Edge candidate retrieval/lineage, Windows versioned OS CPE, MSRC branch/supersedence, RPM caret, Ubuntu enumeration/ESM, source labels, fixed-version ordering, container final layers/whiteouts/RPMdb; OSV/NVD cache lifecycle end-to-end; counts/effective verdicts match across Overview/Assets/Detail/ReportView; migration fixtures from prior schemas pass; backup/restore drill succeeds; snapshot atomic swap/retention tests pass; all known detection limitations explicitly surfaced in UI/reports. |
| **3 — Scale, operability, release engineering** | Weeks 6–10 | P1-11, P2-6, P2-9, P3-4; load test harness; retention defaults; materialized read model/Postgres decision; release automation with signing/SBOM/rollback; readiness/metrics/alerting | Published load test at 10/100/1,000/10,000 endpoints with agreed latency/error targets and zero lost reports; dashboard read path no longer rebuilds all report JSON per request at scale; bounded scan worker concurrency; `/api/ready` fails on DB loss, background loops supervised and metrics exported; signed server image with SBOM/provenance and automated release workflow; deploy takes verified backup and rolls back automatically on failed smoke; branch protection and pinned tools active. |
| **4 — UX, contracts, coverage & governance** | Weeks 10–14+ | P2-10, P2-12, P3-1, P3-2, P3-3, P3-5; remaining P2-11 coverage (per-binary Windows, wsusscn2, pending reboot, container formats); documentation/process reset | URL filters/CTAs/Scans/errors/confirmations fixed and covered by multi-browser Playwright with deterministic fixtures; OpenAPI/schema contract tests + fetch timeout/abort; main JS bundle within agreed budget and lint in CI; docs/version/tests automatically validated; queue-full and protocol negotiation tested; accessibility gaps closed; ADRs and repo boundary decision recorded; genuine KB uninstall/reopen live validation completed or explicitly accepted as blocked with risk sign-off. |

**Delivery discipline during the roadmap:** every fix lands as a small PR with its regression test, evidence, docs update, and rollback note; no feature work is mixed into stop-ship PRs; each phase ends with a fresh backup/restore or upgrade drill and a signed release candidate; `master` stays green and protected throughout.

---

## G. Production Readiness Checklist

Statuses: **PASS** = meets production bar with minor follow-up; **PARTIAL** = works with material gaps; **FAIL** = blocking; **N/A** not assessed.

| Readiness area | Status | Evidence / blocking item(s) |
|---|---|---|
| Functional core workflows (scan, report, remediation, agent push, trends) | **PARTIAL** | End-to-end Chromium suite and Go tests pass; manual sync is broken (P0-4), UI data-loss bugs (P1-10), URL/scan/error flows (P2-10), incomplete report recovery (P2-10). |
| Vulnerability detection accuracy & honesty | **FAIL (gate)** | Fail-closed design and Windows MSRC work are strong, but stale NVD cache (P0-3), OSV Modified ignored (P1-6), matching gaps (P1-7/P1-8), container parsing (P2-7), count inconsistency (P2-8) block treating findings as sole remediation truth. Deployed 0.15.57 also lacks unreleased Windows detection and Edge-lineage fixes. |
| Authentication, authorization, session management | **FAIL** | Admin routes operator-accessible (P1-3); AI key leak/SSRF (P1-4); sessions non-revocable and token in localStorage (P1-5); TLS/proxy header trust (P0-2). Core password hashing, CSRF, rate limiting, RBAC framework are good. |
| Agent and artifact supply chain | **FAIL** | Unsigned Linux installer fallback and HTTP retry (P0-1); manual agent releases; signed Windows installer/self-update are strong. Live agents at 0.4.25 vs candidate 0.4.27 need controlled upgrade validation. |
| Secrets and sensitive data protection | **PARTIAL/FAIL** | Secrets plaintext in config/DB, backup chmod window, webhook/DNS SSRF, enrollment token exposure, file modes not enforced (P2-2); AI encryption key beside credentials. |
| Data integrity, backup, restore, upgrades | **PARTIAL/FAIL** | Receipt/derived split and swallowed errors (P1-1); cross-host remediation mutation (P1-2); non-transactional reconcile/host uniqueness (P2-1); retention/snapshot atomicity (P2-4); no schema versioning/restore drill (P2-5). `VACUUM INTO` backup is a good primitive. |
| Reliability and failure handling | **PARTIAL/FAIL** | Manual sync cancellation (P0-4); cancel/requeue/feed races (P1-9); shallow health and unsupervised loops (P2-6); queue eviction/block behavior (P3-2). Cancellation/idempotency tests and agent backoff are good foundations. |
| Performance and scalability | **FAIL for 10–10,000 endpoints** | Full dataset rebuild per request, single SQLite writer, unlimited scan goroutines, default unlimited retention, 32 MB reports, no load tests (P1-11). Usable at lab/small fleet scale; not tested at 100+. |
| User experience and accessibility | **PARTIAL** | Design system, responsive layouts, axe checks and focus handling pass in Chromium; P1 data-loss bugs, P2 state/CTA/error bugs, P3 accessibility/resilience gaps must be fixed. Firefox/WebKit not run locally; WebKit flaked on master. |
| Testing and QA | **PARTIAL** | Strong breadth and passing local suites/race; missing failure-mode tests for every P0/P1, no load tests, WebKit master failure, 5 conditional skips, stale test counts in docs. |
| CI/CD and release engineering | **FAIL** | Master unprotected and red post-merge; mutable action/tool references; gosec scoped to ~18% of lines; no race job; manual deployment with dirty-tree allowance, container removal before start, placeholder rollback, no mandatory backup; no signed server release artifact/SBOM/provenance. PR #7 checks all green and native Windows coverage are positives. |
| Operations and observability | **FAIL/PARTIAL** | Logs and audit exist; no readiness dependency check, no panic supervision, no operational metrics/tracing/alerting/dashboards, audit gaps/export (P2-3, P2-6, P3-4). |
| Documentation and process | **PARTIAL/FAIL** | Quality docs are detailed but stale/contradictory across README, VULN, UI, BACKLOG, DEPLOYMENT, assurance matrix, testing counts; versions drift; issues/dependabot off; stale PR #1; single-maintainer rapid self-merge (P3-1, P3-5). |
| Live deployment alignment | **FAIL** | Live server `0.15.57`; docs claim `0.15.56`; HEAD branch `b542f9e` is 5 commits ahead and unmerged/unvalidated by CI; candidate agent `0.4.27` vs live baseline `0.4.25`; isolated Windows/trends validation not deployed. |

**Production readiness verdict:** **Not ready.** Candidate use is limited to a controlled, authenticated lab/small deployment behind HTTPS with strict network exposure, backups, and manual validation. The release gate for any broader deployment is completion of Phase 0 and Phase 1, with Phase 2 required before relying on detection accuracy and Phase 3 required before claiming 10,000-endpoint scalability.

---

## H. Engineering Standards

These standards translate the findings into enforceable expectations. They should be adopted as the repository's Definition of Done and review checklist.

### Code and review
- Every change lands through a pull request against a protected `master` with at least one required check suite and review; no direct pushes, no self-merged red branches, no dirty-worktree production deploy.
- Guard owns its release version and artifacts. Either extract Guard into its own repository/module with CODEOWNERS, or add explicit path-scoped ownership, CI, security scanning, and docs. Keep schema/code changes small and single-purpose.
- Large files (>800–1,000 lines) are split along domain boundaries when touched (e.g., `web/src/lib/api.ts`, `Settings.tsx`, `handlers.go`, `NewScan.tsx`). No new 500+ line modules without an explicit reason.
- Public/security-sensitive behavior gets code comments explaining invariant and failure mode, not just what the code does. Every bug fix references its root cause and regression test.

### Testing and verification
- **Failure-first tests:** every fix or feature includes at least one test that would fail on the old code, using production-like transport/lifecycle (`httptest.NewServer` for request-context behavior, crash/failure injection for split writes, stale cache fixtures, concurrent goroutines, DB unavailable, retention boundaries).
- **Required test layers:** Go unit + store + HTTP; frontend Vitest for state/data logic; Playwright for every user-visible workflow/state; contract tests for every API field the UI reads; native Windows installer/agent tests; race detector on core Guard packages in CI.
- **No flaky default branch:** browser tests must be deterministic; conditional skips allowed only for explicitly non-critical optional paths, and never keep `master` red. Root-cause timeouts; do not mask with blanket retries.
- **Load/capacity gate:** publish and run a reproducible load suite at 10, 100, 1,000, and 10,000 synthetic endpoints (check-in/claim, report ingest, dashboard read, scan queue, snapshot pull). Define latency/error/loss thresholds before declaring scalability; include DB growth and backup/restore timing.
- **Accuracy corpus:** maintain a versioned detection corpus of CPE/app/OS/Windows/Linux/container cases (including historical false positives, cache updates/rejections, backports, branch mismatches) and require every accuracy change to pass it.

### Security
- **Fail closed by default:** unsigned/insecure releases, untrusted proxy headers, unknown route permissions, missing credentials, ambiguous host identity, malformed builds, and unverified checksums are rejected. Never weaken a check without a documented time-boxed disposition.
- **Centralize security primitives:** one role permission table with route-matrix tests; one outbound URL validator + pinned-IP dialer for all integrations/webhooks/AI; one secret store with encryption key outside the data directory; one file-permission enforcer; one session store with revocation.
- **Least privilege and revocation:** admin-only configuration surfaces enforced by prefix and tested; sessions have idle+absolute expiry and server-side logout/revoke-all; automation tokens are scoped/expiring; browser never persists admin credentials in `localStorage`.
- **TLS everywhere:** non-loopback deployment assumes HTTPS termination through a configured trusted proxy; plain HTTP requires an explicit, documented local-development opt-in. Cookie `Secure`/HSTS derived only from trusted peer/TLS state.
- **Supply chain:** pin every CI action to a commit SHA and tools to versions; publish signed artifacts (agent and server) with checksums, SBOM, and provenance; scan the actual shipped image at build time and triage all findings on a schedule; keep secret scanning/push protection and Dependabot/security advisories enabled.

### Data, schema, and integrity
- **Versioned migrations:** one schema version, ordered idempotent migrations, compatibility rules, fixture tests from previous schemas, fail-closed newer-schema detection, mandatory pre-upgrade backup, documented restore procedure tested at least per release.
- **Durable derived state:** async derivations use an outbox/idempotency key; failures are retained/retried/visible; never ACK durable evidence with silently dropped derivations. Reconciliation runs transactionally per report/host with chronology guards and per-host serialization.
- **Identity normalization:** canonicalize host/asset identity at ingestion/storage; enforce uniqueness/case rules in schema; reject cross-host finding/asset mismatches.
- **Retention and immutability:** every unbounded table has a documented retention policy; pruning is referential-aware and snapshot-safe; immutable evidence/snapshot guarantees are tested; backups are created with restrictive permissions atomically and restore-drilled.

### API, frontend, and UX
- **Contract as code:** publish OpenAPI/JSON Schema or generate TypeScript types; contract tests fail when UI-referenced fields disappear. Errors use one provider-neutral shape/code set, validated server-side bodies, and explicit role errors.
- **Resilient client:** fetch/download requests carry timeouts and abort on unmount; every screen has loading, error, unknown, empty, truncated, and partial-evidence states; never render an API failure as zero.
- **State correctness:** URL query/tab/filter state is shared and bidirectionally synced; destructive actions confirm target/consequence; forms use merge/PATCH semantics and preserve untouched fields/secrets; server validates all inputs before writing any.
- **Accessibility and performance budgets:** WCAG 2.2 AA via automated axe + keyboard/manual checks; bound bundle size (code split routes/charts) and keep table/virtualization/cap disclosure honest at fleet scale.

### Release, operations, and documentation
- **Release train:** single version stamped into server/web/agent/docs from the tag; signed reproducible builds; automated deploy with backup, smoke checks, automatic rollback, immutable image digests; release notes list migration/rollback steps and known limitations.
- **Operability:** `/api/health` liveness and `/api/ready` dependency readiness; supervised background loops with panic recovery; structured logs with request IDs; RED metrics and domain gauges; alerts for stale feeds, failed syncs, DB busy/backlog, offline agents, broken readiness.
- **Docs are tested:** README/install commands, deployment versions, bundle numbers, feature/gap lists, and test counts must match reality; CI checks links/formats/version references; historical release notes are labeled as historical; ADRs capture major architecture choices.

---

## I. Final Recommendations (10 Direct Questions)

1. **Is Clanker Guard production-ready today?**  
   **No.** It is conditionally usable only as a small, trusted lab deployment behind HTTPS, authentication, backups, and manual review. It is not ready for untrusted networks or multi-thousand-endpoint fleets. First fix the P0 set and stop-ship release process.

2. **What is the single most urgent thing to do?**  
   **Close the release/security boundary first:** make Linux installs fail closed on signed releases (P0-1), stop publishing plain HTTP and trusting forged forwarded headers (P0-2), then immediately fix the NVD cache (P0-3) and manual sync cancellation (P0-4). The first reason is consequence: today a compromised release path can own endpoints and a direct network path can expose admin credentials.

3. **Should we merge and deploy the five unreleased commits on `feature/windows-fp-and-ticketing`?**  
   **No, not as-is.** They contain valuable work (Windows multi-source detection, trends, ticketing, reasoning controls, Edge fix), but the branch is not CI-tested, depends on the same unpatched paths, and sits on an unprotected repository whose merged `master` is currently red. Fix P0s on top, add the missing regressions, run the full CI/Security/browser matrix on a PR, then merge and deploy with a verified backup and rollback.

4. **Can we trust the vulnerability findings for remediation decisions?**  
   **Only as triage evidence, not as sole truth yet.** The fail-closed framework, evidence/scoped-completeness model, and Windows build/MSRC work are genuinely strong, but stale NVD/OSV caches and confirmed Edge/Windows OS/RPM/MSRC/Ubuntu/container defects can produce both false positives and false negatives. Fix P0-3, P1-6, P1-7, P1-8, P2-7 and run the accuracy corpus before relying on findings for closure/SLA decisions.

5. **What about the Windows/Edge false positives and the KB5068865 work?**  
   The historical EdgeHTML/Chakra false positives and the Appx `CredDialogHost` false positive have targeted fixes in the candidate branch, and the Windows multi-source detection was validated in an isolated environment with real MSRC data and real captured inventory. But the live server `0.15.57`/agent `0.4.25` does not include the unmerged Windows multi-source commit, the live KB5068865 uninstall remained environmentally blocked (controlled replay only), and residual normalization paths (`Microsoft Edge Update`) remain. Do not claim live production accuracy until the branch is deployed and rescanned.

6. **Is it secure enough to expose on a public network?**  
   **No.** The auth core is strong, but the Linux installer, plain-HTTP deploy/proxy trust, operator-accessible admin routes, viewer-triggered AI credential leak/SSRF, non-revocable sessions/localStorage token, plaintext secrets, webhook SSRF, and incomplete audit mean a public exposure carries unacceptable risk. Keep it behind an authenticated HTTPS proxy with tight network policy until Phase 0–1 are complete.

7. **Can it scale to 10–10,000 endpoints?**  
   **No, and there is no evidence it has been tested beyond lab scale.** Dashboard reads rebuild fleet state from all stored report JSON per request, SQLite serializes writes on one connection, scans are unbounded, and retention is unlimited by default. 10,000 agents holding 25-second claim requests plus concurrent report ingestion and dashboard reads will overwhelm the current design. Build the materialized read model/queue/Postgres path (P1-11) and publish load-test results before making any fleet-scale claim.

8. **Is the test suite sufficient and is CI trustworthy?**  
   The test suite is **broad and valuable** — 677 Go tests, 148 Vitest tests, 133 passing Playwright Chromium tests in 8 minutes, race-clean in five core packages, native Windows CI — but it did not cover the failure modes behind the P0/P1 defects and has no load/failure-injection coverage. CI is also **not yet a trustworthy release gate** because `master` is unprotected and red after PR #7 (WebKit `/reports` timeout), actions/tools are mutable, gosec covers only ~18% of the code, and there is no race job or release pipeline. Keep the breadth, add failure/contract/load tests, root-cause flake, and protect the branch.

9. **Is data safe under crashes, retries, concurrent scans, upgrades, and restores?**  
   **Partially, with blocking gaps.** The atomic receipt and immutable snapshots are good foundations, but receipt and derived state can diverge permanently, reconciliation is non-transactional without per-host ordering, findings can mutate other hosts, snapshots swap non-atomically, retention can delete referenced evidence, schemas are unversioned, and no tested restore/rollback exists. Fix P1-1/P1-2, P2-1/P2-4/P2-5 and perform a restore/upgrade drill before trusting the system with sole records.

10. **What should engineering leadership do in the next 30 days?**  
    Declare a stabilization release: **stop feature expansion**, assign owners to the P0/P1 backlog, protect `master`, make CI green and pinned, and deliver Phase 0 + Phase 1 with published regression evidence. Specifically: fix P0-1 through P0-4 in week 1; then P1-1 through P1-6, P1-9, P1-10, P1-3/P1-4/P1-5/P1-1/P1-2 with tests in weeks 2–3; add baseline load harness, versioned migrations/backup/rollback, and a signed release workflow by week 4. The measure of success is not more features — it is a signed, tested, rollback-capable release that cannot lose user data, leak credentials, or silently report wrong vulnerability state.
