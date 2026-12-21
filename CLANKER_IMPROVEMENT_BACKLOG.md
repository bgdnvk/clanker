# Clanker Guard — Prioritized Improvement Backlog

Assessment date: 2026-12-19  
Repository: `/home/dzacharias/clanker-guard`  
Baseline: branch `feature/windows-fp-and-ticketing`, HEAD `b542f9e` (5 commits ahead of `origin/master` at `0f0fb11`)  
Scope: Clanker Guard server, endpoint agent, web UI, installer/deployment, CI/release engineering. Read-only assessment; no application code, commits, branches, PRs, or issues were changed.

See `CLANKER_ENGINEERING_ASSESSMENT.md` for the full evidence record, scorecard, roadmap, and production-readiness verdict.

## Priority and effort definitions

- **P0 — Stop-ship:** security compromise, credential exposure, or a broken core workflow that must be fixed before the next production release.
- **P1 — High:** correctness, data-integrity, authorization, or scalability defect with material operational impact; fix in the next release train.
- **P2 — Medium:** important reliability, hardening, consistency, or maintainability work; schedule in the next two release trains.
- **P3 — Low:** hygiene, documentation, polish, and longer-horizon improvements.
- **Effort:** S = ≤1 day; M = 1–3 days; L = 1–2 weeks; XL = >2 weeks (engineering estimate, not a commitment).

## Summary

| Priority | Count | Focus |
|---|---:|---|
| P0 | 4 | Signed agent installation, TLS/proxy trust, NVD verdict cache, manual intelligence sync |
| P1 | 11 | Report derivation integrity, host binding, admin RBAC, AI credential leak, sessions, feed freshness, matching accuracy, scan lifecycle, data-loss UI bugs, scaling read model |
| P2 | 12 | Reconciliation/fleet integrity, secrets/SSRF, audit, snapshots/retention/backup, migrations/deploy safety, readiness/health, container SBOM, metric consistency, CI/supply chain, UX state bugs, detection coverage, API/frontend contracts |
| P3 | 5 | Docs/version drift, queue/agent compatibility, accessibility/UI polish, observability, repository/process hygiene |

---

## P0 — Stop-ship

### P0-1 — Make Linux agent installation fail closed on signed releases

- **Problem:** The Linux installer accepts a release with no signature and falls back to a per-artifact checksum from the same origin, then retries downloads without HTTPS enforcement. An attacker controlling a mirror, the release origin, or a network path can deliver an arbitrary endpoint binary that runs with agent privileges.
- **Evidence:** `scripts/install-agent.sh:130-133` returns success when `SHA256SUMS.sig` is absent; `scripts/install-agent.sh:165-169` retries `curl` without `--proto '=https'`; `scripts/install-agent.sh:213-226` accepts unsigned `SHA256SUMS` or `.sha256`-only releases. `scripts/build-agent-release.sh:63,103` explicitly permits unsigned builds. The PowerShell installer (`scripts/install-agent.ps1:248-267`) already fails closed on missing or invalid `SHA256SUMS.sshsig`; only Linux is weaker.
- **Root cause:** Linux installer retained an unsigned compatibility path and a checksum-only trust fallback; release build does not refuse to publish unsigned artifacts.
- **Files:** `scripts/install-agent.sh`, `scripts/build-agent-release.sh`, `scripts/install-agent.ps1`, `scripts/install-agent.test.ps1` (add Linux test coverage or shell test hook).
- **Fix:** Require a valid pinned Ed25519 signature over `SHA256SUMS` on every install path (prefer the existing SSHSIG manifest for parity with Windows, or fail closed on either manifest/signature absence). Remove unsigned manifest and per-artifact-only fallbacks; enforce HTTPS (`--proto '=https' --tlsv1.2`) with no insecure retry except an explicit, documented local-development opt-in. Make `build-agent-release.sh` exit non-zero when the signing key or required signature files are missing.
- **Benefit:** Removes an endpoint remote-code-execution supply-chain path and makes Linux and Windows installers equally trustworthy.
- **Effort:** S.
- **Dependencies:** None.
- **Risks:** Older releases without signatures can no longer be installed by the strict installer; document supported release floor and migration. Local/offline mirrors need a documented opt-in if required.
- **Acceptance criteria:** A release without `SHA256SUMS.sig`/`.sshsig` is rejected; a tampered manifest or artifact is rejected; `build-agent-release.sh` fails without a signing key; HTTP and HTTPS-without-signature installs fail in tests; no per-artifact checksum fallback remains.
- **Regression tests:** Shell tests for missing signature, bad signature, tampered checksum, unsigned build, HTTP base URL rejection; keep and extend `scripts/install-agent.test.ps1` for Windows parity.

### P0-2 — Enforce TLS/proxy trust and stop publishing plain HTTP on all interfaces

- **Problem:** The deployment script publishes port 8787 on all interfaces and runs the server over plain HTTP, while the server marks cookies `Secure` and emits HSTS based on any client-supplied `X-Forwarded-Proto: https` header. If the host firewall or reverse proxy does not block direct port access, credentials, session cookies, and agent tokens traverse the network in cleartext and header spoofing can influence cookie/HSTS behavior.
- **Evidence:** `scripts/deploy-docker4.sh:38-39,168,180` defaults `LISTEN=0.0.0.0:8787` and `-p $PORT:8787`; `internal/vuln/api/auth.go:272-278` `requestIsHTTPS` returns true for any `X-Forwarded-Proto: https` without checking the peer against trusted proxies; `internal/vuln/api/api.go:442-455` uses it for HSTS; `internal/vuln/api/auth.go:206-217` uses it for `Secure` cookies. The live public endpoint is fronted by Cloudflare with HTTPS/HSTS (verified via `curl -I https://clanker.securenetworks.cloud/login`), but the published origin port is still exposed by the deployment contract.
- **Root cause:** TLS termination is assumed to be a proxy, but the deployment default and forwarded-header trust model do not enforce that assumption.
- **Files:** `scripts/deploy-docker4.sh`, `internal/vuln/api/auth.go`, `internal/vuln/api/api.go`, `cmd/vuln.go` / serve flags, deployment docs.
- **Fix:** Default the published port to loopback (`127.0.0.1:8787:8787`) or require an explicit `--public-port`/`--listen` acknowledgment. Honor `X-Forwarded-Proto`/`X-Forwarded-Host` only when the immediate peer is in `CLANKER_GUARD_TRUSTED_PROXIES`; otherwise derive scheme from `r.TLS`. Add a documented TLS/reverse-proxy deployment profile (`--secure-cookies`/require HTTPS) and make HSTS emission depend on trusted HTTPS. Add a preflight check that fails deployment if network auth is enabled without a TLS-terminating proxy or explicit insecure-opt-in.
- **Benefit:** Protects admin sessions and agent tokens from interception and removes a spoofable security-header input.
- **Effort:** S–M.
- **Dependencies:** None; coordinate with reverse-proxy config on docker4.
- **Risks:** Changing the default bind can break setups that rely on direct LAN access; provide an explicit migration flag and document it. Proxy IP ranges must be configured correctly or cookie flags/client IP behavior changes.
- **Acceptance criteria:** Default deployment binds loopback only; untrusted `X-Forwarded-Proto` is ignored for cookies/HSTS/client-IP behavior; trusted proxy request still yields `Secure`/HSTS; test coverage covers direct HTTP, trusted proxy, and untrusted proxy; deployment smoke test rejects a non-TLS public bind without opt-in.
- **Regression tests:** API tests for `requestIsHTTPS`/cookie `Secure`/HSTS with trusted and untrusted peers; deployment script dry-run tests; existing auth tests remain green.

### P0-3 — Fix NVD evaluation cache expiration and invalidation

- **Problem:** Cached per-(product, version, CVE) verdicts never expire and are never invalidated when NVD data changes. A scan that cached `vulnerable` for a later-corrected or REJECTED CVE keeps reporting it forever; a cached `not_affected` hides newly published range information. Cache hits also bypass the rejected-CVE check and vendor-advisory override.
- **Evidence:** `internal/vuln/apps/assessor.go:535-543` calls `EvalCacheGet` without a TTL check; `CacheTTL` is only defaulted at `internal/vuln/apps/assessor.go:213-214` and never read; `internal/vuln/nvd/store.go:504-529` ignores `checked_at`; `InvalidateEvalCache` is defined at `internal/vuln/nvd/store.go:530-543` but has no call sites in `internal/vuln` (grep); `SaveCVEs` at `internal/vuln/nvd/store.go:118` does not invalidate; cache-key dimensions omit mapping method, edition, channel, and OS target.
- **Root cause:** An intended optimization was persisted without the promised invalidation/expiry lifecycle or safety checks.
- **Files:** `internal/vuln/apps/assessor.go`, `internal/vuln/nvd/store.go`, `internal/vuln/nvd/sync.go`, tests in `internal/vuln/apps/*_test.go` and `internal/vuln/nvd/*_test.go`.
- **Fix:** Invalidate affected cache rows whenever a CVE is inserted/updated/rejected or a full sync runs; either remove cached rejection/vendor override bypasses or include all evaluation inputs in the cache key; expire entries by `checked_at` using `CacheTTL`; add schema migration/cleanup for existing rows. Consider disabling the cache by default until a versioned key and invalidation tests exist.
- **Benefit:** Restores trust in application CVE verdicts and prevents permanent false positives/negatives after advisory corrections.
- **Effort:** S–M.
- **Dependencies:** None.
- **Risks:** Invalidating millions of cache rows can add sync latency; batch deletes or bump a cache generation key instead of deleting row-by-row. Existing deployed caches need a one-time clear/migration.
- **Acceptance criteria:** A changed/rejected NVD CVE is re-evaluated on the next scan; expired entries are recomputed; rejected CVEs never return as vulnerable from cache; vendor advisory overrides apply on cache hits; cache key includes all result-affecting inputs; tests prove each path.
- **Regression tests:** NVD tests for TTL expiry, update invalidation, rejection invalidations, cache-hit vendor override, cache-key differentiation by edition/OS/mapping; end-to-end app assessor scan before/after record update.

### P0-4 — Make manual intelligence sync outlive the HTTP request and record accurate history

- **Problem:** A manual KEV/EPSS/NVD/MSRC sync is started asynchronously with a context derived from `r.Context()`. Go's HTTP server cancels that context when the handler returns, so the worker is cancelled immediately after returning `202 Accepted` and records a cancelled sync. Separately, the consolidated sync history always writes zero counts and labels manual runs as scheduled.
- **Evidence:** `internal/vuln/api/synchandlers.go:39` passes `r.Context()` to `syncOneSource`; `internal/vuln/api/syncregistry.go:133` creates `jobCtx, cancel := context.WithCancel(ctx)` and launches the worker with `jobCtx` (`:152-167`); `intel.RecordSyncRun` hardcodes `Mode: "scheduled"` (`:141-143`); worker totals remain zero (`:156-170`). `internal/vuln/api/syncapi_test.go:286` uses `httptest` requests whose context is never cancelled after return, masking the production behavior.
- **Root cause:** Background work reused the request context; tests exercised handlers directly rather than through a real HTTP server lifecycle. Sync history was left as a placeholder.
- **Files:** `internal/vuln/api/synchandlers.go`, `internal/vuln/api/syncregistry.go`, `internal/vuln/api/syncapi_test.go`, `internal/vuln/intel/sync*.go`.
- **Fix:** Detach background work with `context.WithoutCancel(r.Context())` (or a server-owned root context cancelled on shutdown), cancel only through the registry/shutdown path. Pass the real trigger mode (`manual`/`scheduled`) and populate total/imported/updated/failed from source sync results; close stalled rows. Add a test that drives the handler through `httptest.NewServer` and asserts the sync completes after the HTTP response closes.
- **Benefit:** Restores the manual "sync now" action and makes sync history operationally truthful.
- **Effort:** S.
- **Dependencies:** None.
- **Risks:** Detached work must still stop on server shutdown and be bounded by per-source timeouts; avoid leaks by tracking with `sync.WaitGroup` (already present) and a root shutdown context.
- **Acceptance criteria:** Manual sync completes successfully after HTTP response completion; cancel endpoint still stops it; server shutdown cancels workers; history shows `manual` vs `scheduled` and non-zero totals when data is imported; stalled/failed rows close correctly.
- **Regression tests:** New real-server test for manual sync completion and cancellation; history schema assertions for mode/totals; existing sync endpoint tests converted or supplemented to use a real server where timing matters.

---

## P1 — High priority

> **Implementation status (2026-12-20):** P0-1 through P0-4 and P1-1 through
> P1-11 are implemented in the working tree with regression tests and passing
> Go/Vitest suites (P1-11 retains the documented capacity limits: no 10,000
> simultaneous held long-poll claim test and no PostgreSQL adapter). The notes
> below remain the historical problem descriptions and acceptance criteria used
> to verify the fixes.

### P1-1 — Make report ingestion and derived state repairable and idempotent

- **Problem:** Report receipt commit and derived state (remediation reconciliation, Windows diagnostics update, trend snapshot) are separate operations. If the process crashes or a derivation fails after the receipt commits, an ACK-losing retry is treated as a duplicate and skips reconciliation/snapshot creation; errors from reconcile and trend recording are logged and discarded. The report exists while remediation/trends are missing or stale, and backfill runs only at startup.
- **Evidence:** `internal/vuln/api/receipt.go:24-91` commits receipt/task/agent atomically; `internal/vuln/api/fleet.go:343-363` calls `reconcileReport` only when `!duplicate`; `internal/vuln/api/remediation.go:44-48,77-80` logs and returns partial counts on errors; `internal/vuln/api/trends.go:243-246` ignores snapshot errors; `internal/vuln/api/remediation.go:111-141` runs backfill only at startup. Existing tests (`TestClaimReceiptIsAtomicAndImmutable`) cover receipt atomicity only.
- **Root cause:** Two-phase derivation without an outbox, retry marker, or durable repair loop.
- **Files:** `internal/vuln/api/receipt.go`, `internal/vuln/api/fleet.go`, `internal/vuln/api/remediation.go`, `internal/vuln/api/trends.go`, `internal/vuln/intel/store.go`, `internal/vuln/trends/store.go`.
- **Fix:** Prefer making derivation part of the same database transaction or add a durable `report_derivations` outbox row committed with the receipt, with idempotent workers and retry/backoff. On duplicate receipt, check derivation completion and enqueue repair if incomplete. Surface persistent derivation failures in API/UI/health rather than only warn logs. Add a startup plus periodic repair sweep.
- **Benefit:** Eliminates permanent divergence between findings, remediation work, diagnostics, and trend history after crashes or transient DB errors.
- **Effort:** M–L.
- **Dependencies:** Schema migration discipline (P2-5), transactional reconciliation (P2-1).
- **Risks:** Retrying reconciliation must be idempotent and preserve per-host ordering; large backfills must be bounded and lock-friendly.
- **Acceptance criteria:** Killing/erroring derivation after receipt commit and retrying the same upload repairs derived state; duplicate uploads do not lose snapshots or remediation; derivation failure is visible; idempotent re-run produces no duplicate items/snapshots; crash-injection test passes.
- **Regression tests:** Fault-injection tests for reconcile/snapshot failure + retry; duplicate upload after incomplete derivation; startup/periodic repair test; assertions that task/receipt responses remain accepted while repair completes.

### P1-2 — Bind findings and absence reconciliation to the authenticated host

- **Problem:** Remediation trusts `finding.Asset` without checking it against the report's enrolled host, and absence reconciliation iterates every asset named by findings. An agent enrolled for host A (or a crafted report) can create work items on host B and move B's open items to pending verification based only on A's complete report. Network scans legitimately use different asset labels, while dashboard views force the report host, so network findings never link cleanly to work items.
- **Evidence:** `internal/vuln/remediate/remediate.go:457-460` keys work by `f.Asset`; `internal/vuln/api/remediation.go:62-77` builds the absence asset set from `rep.Metadata.Host` plus every `f.Asset`; `internal/vuln/remediate/store.go:548-577` moves non-terminal items with a different `ReportID` to pending verification; `internal/vuln/api/fleet.go:284-288` validates only `metadata.host`; `internal/vuln/api/dataset.go:593` and `internal/vuln/api/handlers.go:771` force the report host for display; `internal/vuln/scan/modes.go:120-126` and `internal/vuln/netscan/nvd.go:308` use network asset labels.
- **Root cause:** Asset ownership/mapping is implicit and applied inconsistently between ingestion, remediation, and presentation.
- **Files:** `internal/vuln/remediate/remediate.go`, `internal/vuln/remediate/store.go`, `internal/vuln/api/fleet.go`, `internal/vuln/api/remediation.go`, `internal/vuln/api/dataset.go`, `internal/vuln/scan/modes.go`.
- **Fix:** Define an explicit server-side rule: for endpoint reports, all relevant findings must have `Asset` empty or equal (case-normalized) to the authenticated host; reject or quarantine mismatches. Restrict absence reconciliation to the authenticated report host. For network/SBOM reports, map each finding to an explicit asset principal and do not allow absence reconciliation to mutate unrelated hosts; document and test network asset semantics.
- **Benefit:** Prevents cross-asset data tampering and fixes missing remediation links for network findings.
- **Effort:** M.
- **Dependencies:** P2-1 host normalization and transactional reconciliation.
- **Risks:** Existing historical reports may contain mismatched assets; migration should reclassify or quarantine them without silently closing items. Multi-asset network scans need a defined mapping model.
- **Acceptance criteria:** Agent A report naming host B cannot create or move B's remediation items (403/400 or quarantined); absence reconciliation only touches the report host; network scan findings map to a documented asset and remediation works or is explicitly excluded; compatibility tests for existing reports.
- **Regression tests:** Cross-host tamper test (agent A -> host B); absence isolation test; network scan remediation mapping test; legacy report migration test.

### P1-3 — Enforce admin permission on every admin configuration and policy route

- **Problem:** The central permission table matches `/api/settings` exactly and only checks `/api/integrations/`, so several sensitive configuration routes fall through to `PermWrite` (operator). Operators can store AI/NVD credentials, change AI/automation configuration, run automation, and alter remediation SLA policy, contradicting the documented role model.
- **Evidence:** `internal/vuln/api/permissions.go:15-38` returns `PermAdmin` only for exact `/api/settings` or `/api/integrations/` prefixes; routes `/api/settings/ai*`, `/api/settings/nvd-key`, `/api/settings/automation*`, `/api/remediation/policy` are registered in `internal/vuln/api/api.go:356-368,344-346`; role description in `internal/vuln/auth/auth.go:108-111` and `web/src/components/AccessPanel.tsx:22-26` promises admin-only configuration.
- **Root cause:** Prefix matching was written for exact paths; no route-by-route role test matrix existed.
- **Files:** `internal/vuln/api/permissions.go`, `internal/vuln/api/api.go`, `internal/vuln/api/permissions_test.go` (or auth/user role tests).
- **Fix:** Match `/api/settings/` and `/api/remediation/policy` (and any future admin config routes) as `PermAdmin`, keeping public/read rules explicit. Add a table-driven test enumerating every registered route/method and expected permission level, and fail closed on unknown mutations to admin configuration. Review `/api/feeds/update` and `/api/ask` for intended role.
- **Benefit:** Prevents privilege escalation from operator/viewer to credential/config control.
- **Effort:** S.
- **Dependencies:** None.
- **Risks:** Existing operator workflows that legitimately edit policy will need admin assignment; document role change.
- **Acceptance criteria:** Operator/viewer receive 403 on all `/api/settings/*` mutations, NVD key, AI/automation endpoints, and remediation policy; admin succeeds; route-permission matrix test covers all registered routes.
- **Regression tests:** Table-driven role tests for every admin route; existing auth/permission tests remain green; Playwright test for read-only/operator visibility.

### P1-4 — Stop AI model discovery from sending credentials to the wrong host or acting as a viewer SSRF

- **Problem:** AI settings keep one global endpoint override used for whichever provider is queried. With an endpoint configured for Ollama/Azure, a read-only user can call `GET /api/settings/ai/models?provider=google&refresh=1`; the server sends Google's API key in the query string to the configured endpoint. Endpoint URLs are not restricted to HTTPS or blocked from private/link-local targets, and model discovery is a state-changing outbound request triggered by GET.
- **Evidence:** `internal/aihub/store.go:70-71,99` stores one global `Endpoint`; `internal/aihub/discovery.go:52-92,145-225` selects `settings.Endpoint` for any provider and places query-key credentials in the URL via `applyAuth`; `internal/vuln/api/ai.go:294-316` handles discovery; `internal/vuln/api/permissions.go:15-20` classifies all GETs as `PermRead`; no URL destination validation exists.
- **Root cause:** Endpoint override is per-installation rather than per-provider, and discovery uses GET with no egress policy.
- **Files:** `internal/aihub/store.go`, `internal/aihub/discovery.go`, `internal/aihub/provider.go`, `internal/vuln/api/ai.go`, `internal/vuln/api/permissions.go`, `web/src/components/AISettings.tsx`.
- **Fix:** Scope endpoint overrides to the provider that requires them (Azure/Ollama/self-hosted); reject or ignore another provider's endpoint. Require HTTPS for credentialed remote providers (allow explicit loopback-only HTTP exception). Validate destination host/IP (block link-local/metadata and optionally private ranges unless opted in), pin resolved IPs for the request, and make refresh/catalog refresh a POST admin-only action; cache GET should be side-effect free. Do not include secrets in URLs where avoidable (use header when provider supports it).
- **Benefit:** Eliminates a credential exfiltration and SSRF path reachable by a viewer.
- **Effort:** M.
- **Dependencies:** P1-3 admin route fix; shared outbound URL validator (P2-2).
- **Risks:** Legacy saved endpoint semantics must migrate; Azure custom resource URLs must remain supported; local Ollama over HTTP must stay usable on loopback.
- **Acceptance criteria:** Discovery for provider X never uses provider Y's endpoint; non-HTTPS credentialed provider endpoints are rejected; link-local/private requests blocked unless explicit; GET model list never triggers external fetch; viewer receives 403 on refresh; existing provider tests updated.
- **Regression tests:** Unit tests for per-provider endpoint/auth binding and URL validation; API role test for viewer refresh; SSRF/link-local/redirect tests; migration test for legacy settings.

### P1-5 — Make sessions revocable and remove long-lived admin tokens from browser storage

- **Problem:** Browser sessions are stateless HMAC cookies valid for 30 days; logout only clears the cookie, so a stolen cookie remains valid until expiry or a password/epoch change. Token mode grants admin and never expires; the browser stores the legacy token in `localStorage`, readable by any XSS. There is no "sign out everywhere"/session list, idle timeout, or per-token scope/expiry.
- **Evidence:** `internal/vuln/auth/auth.go:50` sets `DefaultSessionTTL = 30 * 24 * time.Hour`; `auth.go:656-704` validates signature/epoch only (no server-side session record); `internal/vuln/api/auth.go:191-204` logout only clears cookie; `internal/vuln/api/auth.go:116-140` accepts static token; `web/src/lib/api.ts:844-872` stores/reads token in `localStorage`; no revocation handler/route exists.
- **Root cause:** Cookie sessions were designed stateless for restart survival; token auth remains as a bootstrap compatibility path.
- **Files:** `internal/vuln/auth/auth.go`, `internal/vuln/api/auth.go`, `internal/vuln/api/users.go`, `web/src/lib/api.ts`, `web/src/pages/Login.tsx`, `web/src/components/AccessPanel.tsx`.
- **Fix:** Add server-side session records with hashed IDs, revocation on logout, per-user idle and absolute TTLs, a "revoke all sessions" action, and session listing; bind cookies to the session record. Provide a migration window for existing signed cookies (or force re-login once). Deprecate browser localStorage token entry in favor of cookies; shorten/expire tokens or scope them, and document token use for automation only.
- **Benefit:** Reduces impact of cookie theft/XSS and gives operators immediate account containment.
- **Effort:** M.
- **Dependencies:** Schema migration; session tests.
- **Risks:** Session store adds a DB read per request (cache carefully); forcing logout on upgrade is acceptable if documented; automation token users need migration guidance.
- **Acceptance criteria:** Logout invalidates the session server-side and a replay of the old cookie fails; revoke-all invalidates all sessions; idle/absolute expiries enforced; browser no longer persists admin token in localStorage; existing password/token compatibility tests updated.
- **Regression tests:** Revoked/replayed cookie test, idle timeout test, revoke-all test, XSS/localStorage removal e2e test, restart persistence test.

### P1-6 — Refresh cached OSV advisories when upstream revisions change

- **Problem:** The OSV/advisory cache is treated as final forever. The engine comment says it skips fetching "unless a newer revision exists", but the cached record is used without comparing `VulnRef.Modified`; updated advisory ranges/fixes never reach scans once cached.
- **Evidence:** `internal/vuln/assess/engine.go:295-300` returns any cached advisory without comparing `Modified` to the query ref; no freshness/expiry check; cache update path only runs when missing.
- **Root cause:** Incomplete cache-hit condition; no negative/positive freshness policy for advisory revisions.
- **Files:** `internal/vuln/assess/engine.go`, `internal/vuln/intel/osv.go`, `internal/vuln/intel/store.go`, advisory tests.
- **Fix:** Compare cached `Modified` (and source metadata) to the query ref; if the ref is newer, unknown, or cache entry older than a configured TTL, fetch and replace. Propagate fetch failure with the cached copy and an explicit warning/partial status rather than silently using stale data; record cache freshness in scan coverage/limitations.
- **Benefit:** Prevents stale vulnerability ranges/fixes from producing false positives or negatives and makes offline/online freshness honest.
- **Effort:** S.
- **Dependencies:** None; coordinate with P0-3 NVD cache lifecycle.
- **Risks:** Extra network calls per scan for many advisories; batching/deduping and caching negative fetch timestamps needed to avoid rate/latency spikes.
- **Acceptance criteria:** Modified advisory triggers refetch and new verdict; unchanged advisory uses cache; fetch failure returns stale-with-warning/partial rather than silent stale; test asserts updated range fixes previous verdict.
- **Regression tests:** Cached advisory with newer Modified ref; cache unchanged; upstream revision changes verdict; offline fetch failure retains warning/partial state.

### P1-7 — Fix application/OS matching correctness (Edge candidate retrieval, Windows OS criteria, Ubuntu binaries, source labels, fixed-version order)

- **Problem:** Several confirmed matching gaps cause false negatives, false positives, or wrong remediation guidance: (a) NVD candidate queries for modern Edge request only `microsoft:edge_chromium`, so CVEs indexed only under `microsoft:edge` are never retrieved even though the evaluator has a version-scoped alias; (b) Windows app OS targets use CPE wildcard versions, so AND configurations requiring `windows_10:22h2`/`windows_11:24h2` never match; (c) Ubuntu binary advisories return `needs_investigation` for older affected builds even when the exact installed version is enumerated, and Ubuntu Pro/ESM entries are skipped without coverage accounting; (d) distro source labels misclassify `RLSA-` as Red Hat and Alma/Fedora/SUSE IDs as OSV, downgrading vendor verdicts; (e) remediation picks the lexicographically last fixed version and can recommend an older one (`120.0.9` over `120.0.10`).
- **Evidence:** `internal/vuln/apps/assessor.go:396` and `internal/vuln/nvd/store.go:391-400` exact product lookup; `internal/vuln/cpe/match.go:361-383` alias not used by candidate retrieval; `internal/vuln/apps/assessor.go:720-755` OS targets use `cpe.Any`; `internal/vuln/cpe/match.go:400-410` concrete criteria reject wildcard target; `internal/vuln/assess/matcher.go:160-189` compares against latest binary version before checking exact `Aff.Versions`; `matcher.go:91-94` skips `Ubuntu:Pro`; `internal/vuln/intel/osv.go:313-331` source prefix map; `internal/vuln/assess/matcher.go:51,560-575` treats non-distro as probable; `internal/vuln/cpe/match.go:499` and `internal/vuln/apps/assessor.go:652-661` sort strings and take the last.
- **Root cause:** Retrieval keys assume exact CPE product identity; OS identity lacks release/version; advisory source and remediation ordering were implemented with simple heuristics and missing test cases.
- **Files:** `internal/vuln/apps/assessor.go`, `internal/vuln/nvd/store.go`, `internal/vuln/cpe/match.go`, `internal/vuln/assess/matcher.go`, `internal/vuln/intel/osv.go`, `internal/vuln/assess/*_test.go`, `internal/vuln/cpe/*_test.go`.
- **Fix:** Expand candidate retrieval for `microsoft:edge_chromium` to include bounded `microsoft:edge` criteria (or index canonical lineage with version bounds) while keeping legacy EdgeHTML false-positive protection; derive OS target version/release from Windows build/edition/state and add server product aliases (`windows_server_2022` etc.); check exact version enumeration before binary-boundary "newer than latest" logic and count/report skipped Pro/ESM advisories as coverage gaps; map all distro prefixes/metadata correctly; select fixed version via semantic version comparison (or advisory range semantics), not string sort.
- **Benefit:** Restores accuracy for Windows app CVEs, modern Edge version-scoped CVEs, Ubuntu/Debian backports, and remediation recommendations.
- **Effort:** L.
- **Dependencies:** P1-8 for shared version semantics; detection test corpus.
- **Risks:** Edge alias expansion could reintroduce false positives if lineage/version bounds are too broad; add regression fixtures from the previously analyzed Edge corpus. OS target versions vary by NVD product naming; use explicit tests per Windows release.
- **Acceptance criteria:** Version-scoped `microsoft:edge` CVE reaches evaluation for `edge_chromium` while unbounded legacy CVEs remain excluded; Windows OS+app AND config matches for 22H2/24H2 and Server 2022; Ubuntu exact enumerated old binary is confirmed affected; Pro/ESM gaps counted; RLSA/Alma/Fedora/SUSE source labels preserve vendor advisory; fixed version `120.0.10` recommended over `120.0.9`.
- **Regression tests:** Add targeted tests for each gap: Edge candidate retrieval end-to-end, Windows versioned OS CPE, Ubuntu exact older binary + Pro coverage, advisory source labels, lexicographic fixed versions.

### P1-8 — Fix RPM comparison and Windows MSRC release/supersedence semantics

- **Problem:** (a) The RPM caret comparison returns the opposite result: `1.0^git1` is treated as newer than `1.0.1` even though rpmvercmp orders it older, producing both false positives and false negatives. (b) When Windows `DisplayVersion` is empty, MSRC matching accepts all releases in the family and takes the minimum fixed build across branches; a 24H2 host (26100.x) can be marked patched by a 23H2 fix (22631.x) → false negative. (c) MSRC upsert keys fixes by `(cve,kb,product_id)` and never removes stale KB rows for a refreshed advisory; an old lower fixed build can survive and mask a vulnerable host.
- **Evidence:** `internal/vuln/version/version.go:249-266` returns wrong sign for caret branches; `internal/vuln/msrc/lookup.go:130-185` sets only a note when release is empty and matches all family releases; `internal/vuln/assess/windows.go:292-303` sorts fixes and takes `minFix`; `internal/vuln/msrc/sync.go:465-495` upserts without deleting old fix rows.
- **Root cause:** Caret logic inverted version ordering; Windows advisory fix selection lacks branch scoping; MSRC sync is append/upsert-only with no supersedence reconciliation.
- **Files:** `internal/vuln/version/version.go`, `internal/vuln/msrc/lookup.go`, `internal/vuln/msrc/sync.go`, `internal/vuln/assess/windows.go`, corresponding tests.
- **Fix:** Correct RPM caret ordering and add rpmvercmp regression vectors; require release/branch identification for Windows client fixes (or derive branch from build number) and never compare builds across branches; on MSRC document refresh, replace fix rows for affected CVE/product/document or explicitly remove superseded KB rows and choose the authoritative fixed build; add ambiguous-release diagnostics and conservative finding when branch cannot be resolved.
- **Benefit:** Corrects Linux RPM verdicts and prevents Windows hosts on newer branches from being reported patched by older-branch fixes.
- **Effort:** M.
- **Dependencies:** Detection corpus and MSRC schema migration.
- **Risks:** Build-to-release mapping must cover Insider/build variants; deleting/replacing fix rows needs transactional sync and tests for multi-document CVEs (e.g., CVE re-published in a later month).
- **Acceptance criteria:** RPM caret vectors match rpmvercmp; unknown Windows release never selects a fix from a different build branch; refreshed MSRC document removes stale lower fixed build; controlled replay tests cover branch mismatch and supersedence.
- **Regression tests:** RPM caret table tests; MSRC lookup unknown-release tests; sync update/removal tests; Windows assessor branch mismatch and stale-fix regression tests.

### P1-9 — Fix scan/task lifecycle races and cancellation correctness

- **Problem:** Several lifecycle races leave endpoints wedged or scans running after cancellation: (a) `RequeueInterrupted` failure is forgotten after one attempt, and the claim query returns a running task ahead of queued work, so a transient requeue failure blocks new scans until lease expiry (~30 minutes); (b) scan cancel checks/updates job state non-atomically and the worker still reconciles/saves a report if it finishes in the race window; `FinishJob` errors are ignored; (c) feed-update jobs register a cancel function tied to the request context, but the worker runs with `context.Background()` and polls/sleeps up to 6 hours, so cancel does not stop work.
- **Evidence:** `cmd/clanker-guard-agent/watch.go:91-97` clears `recoverInterrupted` even when requeue fails; `internal/vuln/fleet/fleet.go:1039-1049` pending query includes running before queued; `internal/vuln/fleet/fleet.go:868-883` refuses new work while a task is running; `internal/vuln/api/handlers.go:1026-1042` cancel check/cancel/finish sequence; `handlers.go:895-925` reconciles after conditional FinishJob; `internal/vuln/intel/jobs.go:56-67` conditional update; `handlers.go:1271-1310` feed update worker uses `context.Background()` and never checks its registered cancel context; `handlers.go:883` starts unlimited goroutines.
- **Root cause:** Cancellation state and background contexts are inconsistent; task selection prefers running over queued; race windows untested.
- **Files:** `cmd/clanker-guard-agent/watch.go`, `internal/vuln/fleet/fleet.go`, `internal/vuln/api/handlers.go`, `internal/vuln/api/cancel_test.go`, `internal/vuln/fleet` tests.
- **Fix:** Retry requeue until success within a bounded budget and keep the flag set on failure; prefer queued tasks over stale running tasks in claim (or requeue/reassign by lease); make cancel and terminal transition atomic (conditional store update first, cancel after; worker must check terminal status before saving/reconciling and must not reconcile a canceled/terminal job); handle/log `FinishJob` errors; run feed update with its own cancellable context derived from server root and check cancellation in the poll loop instead of 500ms sleeps/6h deadline; bound concurrent local scan jobs with a worker queue.
- **Benefit:** Endpoints recover after restarts, cancel actually stops work, and job rows always reflect reality.
- **Effort:** M.
- **Dependencies:** P2-6 background supervision; worker cleanup.
- **Risks:** Task lease/requeue semantics affect agent claim behavior and tests; changing priority could starve interrupted task recovery if not paired with lease handling.
- **Acceptance criteria:** Failed requeue retries and unblocks endpoint; queued task can be claimed while stale running task awaits lease/requeue; cancel during save race never produces reconciled report or revived job; feed cancel aborts within seconds and marks failed/canceled; FinishJob errors logged; bounded scan concurrency test.
- **Regression tests:** Lease regression with failed requeue; race/sequence tests for cancel vs save and terminal job; feed update cancellation test with blocking fake source; queue priority test.

### P1-10 — Fix frontend state-loss bugs in ownership, operations settings, and scan defaults

- **Problem:** Three routine UI actions silently lose or ignore user data: (a) saving an ownership edit sends only six classification fields and erases SSH, runbook, service, mechanism, and maintenance-window fields; saving access details erases environment, criticality, and contact; (b) saving operations settings always sends an empty `webhook_secret` (the API never returns the stored secret), wiping the signing secret on every save; the server also commits policy rows before validating later fields, leaving partial changes on a 400; (c) New Scan starts with hard-coded `offline=false`, `fail_on=high`, `fail_on_kev=false` and sends them, ignoring the saved policy/offline defaults promised in Settings.
- **Evidence:** `web/src/pages/Ownership.tsx:82-90,110-120` and `internal/vuln/remediate/store.go:190-206` full-row `ON CONFLICT` replace; `internal/vuln/api/handlers.go:1433-1438,1472-1513` settings get omits `notify.webhook_secret`, put writes policy before validating release_base/operations; `web/src/pages/Settings.tsx:940-980` sends `secret.trim()`; `web/src/pages/NewScan.tsx:44-47,116-122` hard-coded scan defaults; `internal/vuln/api/handlers.go:892-893` trusts request values.
- **Root cause:** Client and server use replace-all semantics instead of PATCH/merge; forms do not represent secret state; saved defaults are never loaded by New Scan.
- **Files:** `web/src/pages/Ownership.tsx`, `web/src/pages/Settings.tsx`, `web/src/pages/NewScan.tsx`, `internal/vuln/remediate/store.go`, `internal/vuln/api/handlers.go`, `web/src/lib/api.ts`, tests.
- **Fix:** Server-side atomic PATCH/merge for ownership (or send the full record and test all fields); reject/clear secret only on explicit flag/action, with "leave blank to keep" semantics and clear-secret control; validate all settings before one transaction; load saved defaults in New Scan (or omit fields and let the server apply persisted defaults), showing which policy is active.
- **Benefit:** Stops silent data loss and makes saved security/scan policy actually effective.
- **Effort:** M.
- **Dependencies:** Settings API transaction discipline (P2-5), role tests.
- **Risks:** Existing clients may still send full objects; server merge must distinguish "omitted" vs "empty string" (pointer fields or explicit patch schema). New Scan policy change may alter results; display effective values clearly.
- **Acceptance criteria:** Editing team preserves SSH/runbook/service/mechanism/maintenance; editing access preserves classification; saving operations without touching secret preserves it, explicit clear removes it; invalid release_base causes no partial settings writes; New Scan reflects saved offline/fail_on/fail_on_kev defaults; all covered by tests.
- **Regression tests:** Go handler tests for ownership merge and atomic settings validation; frontend unit tests for round-trip fields/secret/NewScan defaults; e2e ownership edit + settings save + new scan policy flow.

### P1-11 — Build a scalable read model and load-test baseline for 10–10,000 endpoints

- **Problem:** Dashboard reads rebuild the entire fleet view from report JSON on every request: `buildDataset` walks every run summary ever stored, loads the latest report per host plus prior reports with unseen positive findings, and sorts/filters in memory; `/api/vulnerabilities` paginates only after building all rows. SQLite runs with a single connection and 30s busy timeout, while local scans open additional pools, and default retention keeps all history. There is no load test, so 10,000-endpoint behavior is unknown and almost certainly non-viable (tens of GB of report JSON parsed per dashboard request at 32 MB/report worst case).
- **Evidence:** `internal/vuln/api/dataset.go:260-435` (`WalkRunSummaries`, `readDatasetReport` per host/prior), `internal/vuln/api/handlers.go:568-678` (in-memory filter/sort then `paginate`), `internal/vuln/intel/store.go:119-123` (`SetMaxOpenConns(1)`, WAL, busy_timeout 30s), `internal/vuln/scan/scan.go:142` opens another cache store per local scan, `internal/vuln/api/handlers.go:883` unbounded scan goroutines, `internal/vuln/api/api.go:74-75` retention default zero, `docs/BACKLOG.md:269` explicitly notes no PostgreSQL adapter or load test.
- **Root cause:** The read path was designed for a lab fleet by projecting immutable report JSON per request; no materialized current-state tables, server-side query pushdown/cache, or capacity test exists.
- **Files:** `internal/vuln/api/dataset.go`, `internal/vuln/api/handlers.go`, `internal/vuln/intel/store.go`, `internal/vuln/api/trends.go`/remediation read paths, `internal/vuln/remediate/store.go`, new load-test harness, docs/architecture ADR.
- **Fix:** Materialize current findings/assets/remediation views into indexed tables updated transactionally on ingest (or a cached snapshot invalidated on change) with server-side filtering, sorting, cursor/offset pagination, and summary aggregates. Move large fleet paths to a production database (PostgreSQL) behind a store interface or prove SQLite limits with scoped writes/single writer; bound scan concurrency with a queue. Add retention defaults/cleanup, payload limits/compaction, and a reproducible load generator covering check-in/claim, report ingest, dashboard queries, scans, and snapshot download at 10, 100, 1,000, and 10,000 synthetic endpoints.
- **Benefit:** Makes the stated 10,000-endpoint goal testable and achievable; removes latency/memory cliffs and DB lock contention for existing small fleets too.
- **Effort:** XL.
- **Dependencies:** P1-1 derivation/outbox, P2-1 transactional reconcile, P2-4 retention/cleanup, P2-5 migrations, P2-9 CI capacity env.
- **Risks:** Large migration; need dual-read/dual-write rollout and backfill validation; preserving evidence/scoped-completeness semantics is essential (never use materialized counts to fabricate "unknown" as zero). Load tests need realistic report sizes/inventory.
- **Acceptance criteria:** Load-test reports published for 10/100/1,000/10,000 endpoints with p95 dashboard API latency target (agreed SLO, e.g. <1s at 1k and <2s at 10k with materialized read model), ingest without lost reports, bounded memory, no SQLite busy failures under concurrent ingest+scan, and documented capacity limit; 10k check-in/claim steady-state test meets connection/SLO targets.
- **Regression tests:** Load-test harness in CI/nightly with thresholds; dataset performance unit/benchmark; query pagination/filter contract tests; failure test when read model lags/outbox backlog is visible rather than silent zeros.

---

## P2 — Medium priority

> **Implementation status (2026-12-20):** P2-1 (transactional/ordered
> reconciliation and case-insensitive unique fleet hosts), P2-2 (credential file
> permissions fail closed, encrypted settings secrets, 0600 backups, shared
> pinned outbound validator/dialer for webhooks and ticketing, enrollment token
> cap/warning), P2-3 (admin-only hash-chained append-only audit with signed
> export and coverage for auth/AI/agent/automation actions), P2-4 (versioned
> atomic snapshot manifest, verified adoption, snapshot-safe retention and
> reference cleanup), P2-5 (schema ledger/PRAGMA versioning, fail-closed newer
> schema, verified pre-deploy backups, dirty-tree refusal, immutable image tags
> and automatic rollback/restore), P2-6 (liveness vs readiness checks,
> supervised background loops with panic recovery/status, single-flight
> maintenance) and P2-9 (master protection, SHA-pinned actions and fixed
> security tool versions, race-detector job, keyless-signed SBOM/provenance
> release workflow, WebKit reports stabilization/repeat runs), P2-7
> (merged-layer container filesystem with OCI whiteouts, status.d, RPM SQLite
> and explicit unsupported-format limitations), P2-8 (shared actionable /
> effective definitions across API/UI/export, Edge Update rule, dictionary
> fallback, severity mapping and Windows clean-note gating), P2-10 (URL state
> for filters/tabs, cross-page filter links, scan polling/cancel and
> incomplete report links, group filters/item IDs/provider-neutral ticket
> endpoint, accessible confirmations, explicit error states), P2-11 (core
> binary file-version checks, pending-reboot/hidden-update diagnostics,
> offline WSUSSCN2 catalog path, .NET Framework mapping and explicit Windows
> limitations; live KB uninstall remains explicitly blocked with reproducible
> reason), and P2-12 (API contract manifest/test/OpenAPI, request timeouts and
> abort, list truncation notices, lazy routes with small main bundle, and a
> web lint gate in CI) are implemented with regression tests.
>
> **P3 status (2026-12-21):** P3-1 (docs/version consistency script, current
> versions/URLs/examples, AGENT_VERSION + embedded VERSION, stale doc claims
> reconciled), P3-2 (never evict unacknowledged queue reports, drain-before-reject,
> queue depth/fullness in status/doctor, protocol/capability headers with clear
> 426 upgrade guidance and legacy-rollout acceptance), P3-3 (bound labels/ids,
> chart focus styling, tab/tabpanel semantics, safe storage wrapper, visible
> history errors, deterministic fixture covering all previously skipped e2e tests,
> 10x WebKit reports repeat, mobile overflow fix), P3-4 (request IDs in logs and
> responses, bounded Prometheus operational metrics at `/api/operations/metrics`,
> signed JSONL audit export, alert/runbook documentation) and P3-5 (stale draft
> PR #1 closed, merged branches pruned, CODEOWNERS, ADRs, Linux/Windows server
> build matrix, scheduled gosec baseline and docs consistency gate) are
> implemented and verified.

### P2-1 — Make reconciliation transactional, ordered, and fleet hosts unique

- **Problem:** Remediation reconciliation is non-transactional read-modify-write per finding/item with no per-host serialization or chronology check; unlimited concurrent scans can interleave reports and lose updates or mark an item pending verification while a newer report still contains it. Fleet hostnames are not unique or case-normalized: `agents.host` has no unique index, enrollment check-then-insert is outside a transaction, and `agentByHost` is case-sensitive while removal/report checks fold case; concurrent enrollments can create duplicates or rotate a token twice, and case variants split assets/trends.
- **Evidence:** `internal/vuln/remediate/remediate.go:450-593`, `internal/vuln/remediate/store.go:548-578`; `internal/vuln/api/handlers.go:883,924` unlimited scans; `internal/vuln/fleet/fleet.go:124-140` schema, `:310-345` enroll check-then-act, `:383` case-sensitive `agentByHost` vs folded checks in `:628`/`api/fleet.go:284`; `internal/vuln/api/trends.go` snapshots keyed by asset string.
- **Root cause:** Per-row updates without transactions/locks/ordering; hostname normalization was never enforced at storage.
- **Files:** `internal/vuln/remediate/remediate.go`, `internal/vuln/remediate/store.go`, `internal/vuln/fleet/fleet.go`, `internal/vuln/api/fleet.go`, `internal/vuln/api/remediation.go`, migrations/tests.
- **Fix:** Wrap per-report reconciliation in one SQL transaction, serialize per host (or optimistic version/finished-at guard), and reject/skip reports older than the last applied report for that host. Add normalized host column + unique index (case-insensitive lower(host)) migration, deduplicate existing rows with operator review, and perform enrollment lookup+insert/update in a transaction with conflict handling. Normalize case consistently in all lookups/trend snapshots.
- **Benefit:** Prevents lost reconciliation updates, out-of-order state, duplicate agents, and split assets.
- **Effort:** M–L.
- **Dependencies:** P1-2, P1-11 read model.
- **Risks:** Existing duplicate host rows need safe migration; transactions across current helper functions must not exhaust SQLite lock; concurrency tests required.
- **Acceptance criteria:** Concurrent reports for same host cannot lose items or apply out-of-order absence; older report does not overwrite newer state; duplicate host enrollment cannot create two active agents; host case variants resolve to same asset; migration preserves existing data.
- **Regression tests:** Concurrent reconcile stress tests; out-of-order report test; concurrent enroll race test; case-variant host migration/enrollment tests.

### P2-2 — Harden secrets at rest, credential file permissions, and outbound integration targets

- **Problem:** Multiple secrets are plaintext at rest or weakly validated: GitLab/GitHub tokens in JSON files; NVD API key and webhook secret in SQLite settings; AI encryption master key stored beside encrypted credentials; backups chmodded only after `VACUUM INTO` completes. Webhook validation permits private/loopback/link-local targets despite a comment claiming otherwise; GitLab/GitHub SSRF validation resolves DNS once and HTTP clients dial normally (DNS rebinding); enrollment tokens are embedded in copyable CLI commands; credential file modes are warned about rather than enforced.
- **Evidence:** `internal/vuln/ticketing/config.go:72-100`, `github_config.go:80-110`, `internal/vuln/api/nvdkey.go:55`, `internal/vuln/api/handlers.go:1494,1510`, `internal/aihub/store.go:162-190`, `internal/vuln/intel/store.go:676-684`, `internal/vuln/api/maintenance.go:161-190`, `internal/vuln/ticketing/gitlab.go:220-276`, `github.go:88-135`, `internal/vuln/api/fleet.go:453-459,768-770`, `internal/vuln/auth/auth.go:253-256`.
- **Root cause:** Incremental secret handling grew per integration; shared validators/dialers and strict file-mode enforcement were not centralized.
- **Files:** `internal/vuln/ticketing/*.go`, `internal/aihub/store.go`, `internal/vuln/intel/store.go`, `internal/vuln/api/maintenance.go`, `internal/vuln/api/fleet.go`, `internal/vuln/auth/auth.go`, `cmd/clanker-guard-agent/*` and scripts.
- **Fix:** Use a central secret store with encryption key from env/secret manager (not beside data), enforce `0600` ownership/modes on load (fail closed or auto-chmod), create backups with 0600 from the start, add reusable outbound URL validation + custom HTTP dialer that resolves and pins approved IPs and blocks link-local/metadata by default, require HTTPS unless explicit opt-in. Remove enrollment tokens from generated shell history where possible (stdin/env prompt or one-time display warning + short cap) and make webhook validation match its documentation.
- **Benefit:** Reduces credential exposure and SSRF risk from admin integrations and backups.
- **Effort:** M–L.
- **Dependencies:** Shared URL/IP validator; AI provider settings migration; deployment config docs.
- **Risks:** Secret-store migration needs backward compatibility for existing installs; pinning IPs behind proxies/CDNs needs careful HTTPS hostname verification; local-only webhook endpoints need explicit opt-in.
- **Acceptance criteria:** All credential files fail closed if permissions are too open; no plaintext long-lived secrets in config/SQLite where avoidable; backup file is created 0600; webhook blocks private/link-local by default; DNS rebinding test cannot redirect validated host; enrollment token workflow does not force shell-history exposure or is capped/warned.
- **Regression tests:** Permission failure tests; backup mode test; SSRF/DNS rebinding tests for webhook/GitLab/GitHub; secret migration/reopen tests; enrollment token UI/command tests.

### P2-3 — Complete audit coverage and protect audit integrity

- **Problem:** Security-relevant events are missing from the audit trail: failed logins only go to stderr; AI credential/settings changes, agent enrollment/token minting, and automation config changes call no audit helper. Audit rows are mutable SQLite rows via the same DB and `/api/audit` is viewer-readable. This weakens investigation and repudiation resistance.
- **Evidence:** `internal/vuln/api/auth.go:146-159` failed login only logs; `internal/vuln/api/ai.go:113-245`, `internal/vuln/api/fleet.go:64-192,435-462` no audit calls; `internal/vuln/api/audit.go:27-41` plain insert/list; `internal/vuln/api/permissions.go:15-20` GET read; `internal/vuln/api/api.go:420` route.
- **Root cause:** Audit calls were added per feature ad hoc; no central middleware/event coverage requirement.
- **Files:** `internal/vuln/api/auth.go`, `ai.go`, `fleet.go`, `audit.go`, `permissions.go`, `automation*`, tests.
- **Fix:** Audit authentication failures/rate limits, credential/config changes, enrollment/token minting/revocation, agent lifecycle, maintenance/backup, role changes; restrict audit read to admin/auditor role; make audit append-only or hash-chained and support signed export/shipping to external SIEM; avoid logging secret values.
- **Benefit:** Enables investigations and meets security-operations expectations.
- **Effort:** M.
- **Dependencies:** P1-3 role table.
- **Risks:** Audit volume growth/retention; hashing chain migration; avoid recording credentials/tokens.
- **Acceptance criteria:** Tested audit entries exist for each listed event; viewer cannot read audit; audit entries cannot be silently modified/deleted via normal API/DB helpers; no secrets in detail fields; retention/export documented.
- **Regression tests:** Audit coverage table tests per endpoint; permission test for viewer; tamper-evidence chain verification test; export round-trip test.

### P2-4 — Make snapshot serving/swapping atomic and retention cleanup safe

- **Problem:** Intel snapshot build renames the DB over the final path, then writes `.sha256`/`.builtat` separately; `adoptSnapshot` trusts sidecars without hashing the database; a crash/concurrent rebuild can leave a valid DB with stale checksum, breaking every agent pull until rebuild. Snapshot handler obtains path+sum under lock then opens path later. Retention pruning deletes runs with no FK cleanup for agent task report IDs or remediation report IDs, and snapshot creation is best-effort, so a failed snapshot plus retention can permanently lose a trend point. Maintenance sweeps have no single-flight guard, so concurrent runs can duplicate digest webhooks/feed refreshes.
- **Evidence:** `internal/vuln/api/intsnapshot.go:91-114,304-320,360-386`; `internal/vuln/api/maintenance.go:32-50,74-83,117-124`; `internal/vuln/intel/store.go:663-669,676-684`; `internal/vuln/api/trends.go:243-246`; `internal/vuln/api/trends/store.go` immutable snapshots; no `PruneRuns` tests found.
- **Root cause:** Multi-file swap without a manifest/atomic versioned generation; cleanup added without referential awareness; maintenance loop not mutually exclusive.
- **Files:** `internal/vuln/api/intsnapshot.go`, `internal/vuln/api/maintenance.go`, `internal/vuln/intel/store.go`, `internal/vuln/api/trends.go`, `internal/vuln/api/remediation.go`, tests.
- **Fix:** Serve snapshots from a versioned path whose checksum/size are computed from the same opened descriptor (or atomically published manifest referencing exact file); clean old generations only after swap; hash/validate adopted snapshots. Make pruning FK-aware or explicit cleanup order (and never delete runs with pending derivation/snapshot; snapshot before prune); add maintenance single-flight/transaction guard; write backups with 0600 from creation via secure temp/umask; add retention default recommendation and VACUUM/compaction guidance.
- **Benefit:** Eliminates agent update failures from torn snapshots and prevents dangling/lost evidence on retention.
- **Effort:** M.
- **Dependencies:** P1-1 derivation outbox, P2-5 migrations.
- **Risks:** Versioned snapshots need disk-space cleanup; changing prune to protect referenced runs may delay space reclamation; transaction locking on maintenance.
- **Acceptance criteria:** Concurrent snapshot rebuild/download never returns mismatched checksum or missing file; adopted sidecar mismatch is detected; prune deletes only eligible runs and cleans/handles references; trend snapshot exists for every complete retained run; concurrent maintenance ticks do not duplicate webhook/refresh.
- **Regression tests:** Snapshot atomic swap/concurrent download/crash-point tests; adopted checksum mismatch test; PruneRuns reference/snapshot tests; maintenance mutual-exclusion test.

### P2-5 — Add schema versioning, pre-upgrade backup, and tested rollback/restore

- **Problem:** There is no database schema version/migration registry; schema changes are ad hoc additive migrations scattered across `intel`, `fleet`, `msrc`, `nvd`, `remediate`, `trends`, `improvement`, and `auth`. Partial migration failures, downgrade/tool-version mismatch, and restore procedures are untested. The deploy script deletes the old container before starting the new one, deploys dirty worktree changes as-is, and gives only a placeholder manual rollback command; there is no automatic pre-deploy DB backup or backup verification.
- **Evidence:** `grep` finds no central schema version/`PRAGMA user_version` for the main app DB (only intel snapshot format uses `user_version` in `intsnapshot.go:379,470`); migrations in `intel/store.go:692-710`, `remediate/store.go:96-128`, `msrc/sync.go:117-140`, `nvd/store.go:669+`, `fleet/fleet.go:848+`; `scripts/deploy-docker4.sh:119-205` builds/deploys as-is, removes container, manual rollback message.
- **Root cause:** Local-first SQLite evolution favored inline `CREATE/ALTER IF EXISTS` without a version coordinator or upgrade/rollback process.
- **Files:** all store `EnsureSchema`/migration sites, new `migrations` coordinator, `scripts/deploy-docker4.sh`, `docs/DEPLOYMENT.md`, tests.
- **Fix:** Introduce a schema-version table and ordered idempotent migrations with a transaction/backup per version, startup refusal on unsupported newer schema, and migration tests from previous release snapshots. Before deploy, take a verified `VACUUM INTO` backup with 0600 on persistent volume, record image/commit digest, keep previous container/image, and run smoke checks with automatic rollback if they fail. Refuse dirty-worktree deploys by default (explicit override flag), tag images by immutable digest/version, and document restore drill.
- **Benefit:** Safe upgrades, recoverability from failed migrations/deploys, and reproducible releases.
- **Effort:** M–L.
- **Dependencies:** P2-4 backup mode; release automation P2-9.
- **Risks:** Migration framework retrofit across many existing tables; old databases need baseline stamping; rollback across schema changes may require backup restore not down-migrations.
- **Acceptance criteria:** Fresh DB and each prior fixture DB migrate to current schema with recorded version; newer-schema DB fails closed with clear error; deploy takes verified backup and rolls back automatically on smoke failure; dirty tree refused unless explicit flag; restore from backup verified by test.
- **Regression tests:** Migration fixture tests from previous schemas; failure/partial migration rollback; deploy dry-run/rollback simulation; backup/restore integration test.

### P2-6 — Add readiness checks, background-loop supervision, and truthful job/sync status

- **Problem:** `/api/health` returns 200 with only version/uptime and never touches SQLite or background state; if the DB is closed/unusable, health stays green while APIs fail. Maintenance, intelligence-sync, snapshot-warm, and feed-update goroutines have no panic recovery; a panic kills a loop silently with no readiness signal or restart. Sync/job history is incomplete (covered partly by P0-4), and started background job failures can be silent.
- **Evidence:** `internal/vuln/api/api.go:546-552` health handler; `api.go:490` recovers only per HTTP request; `internal/vuln/api/maintenance.go:32-50`, `intsync.go:45`, `syncregistry.go:152`, `intsnapshot.go:187,403`, `handlers.go:883,1281` goroutines lack `recover`/supervision; `internal/vuln/api/syncregistry.go:141-172` history zero/mode bug.
- **Root cause:** Liveness endpoint and goroutines were implemented as best-effort; no operational readiness model.
- **Files:** `internal/vuln/api/api.go`, `maintenance.go`, `intsync.go`, `syncregistry.go`, `intsnapshot.go`, `handlers.go`, `cmd/vuln.go` (serve flags), tests.
- **Fix:** Split `/api/health` (liveness) and `/api/ready` (DB `SELECT 1` + schema version + migration/backfill status + required writable dirs; degraded details only for authenticated/admin or minimal non-sensitive status). Wrap every long-lived background loop with panic recovery + structured error metric and restart/backoff; expose last successful run/next due/error age for maintenance and sync; ensure job finish errors are logged and jobs never remain `running` without lease/owner; populate sync totals/mode.
- **Benefit:** Operators and load balancers can detect broken instances; background failures become visible rather than silent.
- **Effort:** S–M.
- **Dependencies:** P0-4; P2-5 schema version.
- **Risks:** Readiness outage during long migrations/backfills must be intentional; avoid exposing DB internals publicly.
- **Acceptance criteria:** DB close/corruption makes readiness fail while liveness stays 200; panic-injected loop is logged and recovered/restarted; background status endpoint reports last success/error; job FinishJob error logged; sync history accurate.
- **Regression tests:** DB-unavailable readiness test; panic recovery test for loop runner; sync status/job failure tests; liveness unaffected by DB failure.

### P2-7 — Parse container image final filesystem correctly (RPMdb, whiteouts, layered duplicates)

- **Problem:** Container image SBOM scanning processes each layer's inventory file independently and appends packages, without applying whiteouts/deletions or deduplicating final package versions. Stale vulnerable versions from earlier layers remain as false positives; RPM-based images (Rocky/RHEL/Fedora/SUSE) are not parsed at all (false negatives); distroless `dpkg/status.d` layouts are missed.
- **Evidence:** `internal/vuln/sbom/image.go:186-191` recognizes only `var/lib/dpkg/status`, `lib/apk/db/installed`, `os-release`; `:244-257` appends packages from each layer without deletion/dedup state; no rpmdb parsing; docs also state RPM images and containerd/remote registries not implemented.
- **Root cause:** Layer scanner implemented as independent archive parsers rather than a merged filesystem view.
- **Files:** `internal/vuln/sbom/image.go`, inventory parsers (`internal/vuln/inventory`), sbom tests/fixtures.
- **Fix:** Assemble merged layer view applying OCI whiteouts and opaque dirs, parse RPMdb (`rpmdb.sqlite`, `Packages`/Berkeley DB where feasible) and `var/lib/dpkg/status.d`, deduplicate packages to final installed state, and mark unsupported formats explicitly as limitations/coverage gaps rather than silently partial.
- **Benefit:** Correct container vulnerability verdicts for upgrades/deletions and RPM/distroless images.
- **Effort:** M–L.
- **Dependencies:** SBOM/container fixtures; docs scope update.
- **Risks:** Complex archive formats/compression and large layers; limits needed for safety; support matrix must be documented.
- **Acceptance criteria:** Layer adding vulnerable package then deleting/upgrading it yields only final state; whiteout directories honored; RPM image yields packages; distroless status.d parsed; unsupported format reported in coverage/limitations.
- **Regression tests:** Multi-layer tar fixtures for add/delete/upgrade + whiteouts; RPMdb fixture; distroless fixture; limit/oversize tests.

### P2-8 — Unify actionable counts/effective verdicts and fix residual mapping/notes

- **Problem:** The same finding is counted differently across screens: Overview counts only confirmed/validated/probable as actionable, Assets/AssetDetail count everything except `needs_investigation` (so `potential` is actionable there), ReportView summary/KEV includes `not_affected` rows that its table hides, and detail warnings use raw `affected` instead of `effective_affected`, so an analyst correction can still show "unresolved". Residual detection issues remain: fuzzy normalization still maps "Microsoft Edge Update" to `microsoft:edge`; dictionary fallback only applies when both vendor and product are empty; Windows WUA "found no applicable vulnerability" note can overclaim when build analysis is uncertain; WUA queries exclude hidden updates without disclosure; severity word "important" maps to critical in generic normalization but high in Windows.
- **Evidence:** `internal/vuln/api/handlers.go:172-176,401-402`, `web/src/pages/AssetDetail.tsx:84-86`, `internal/vuln/report/report.go:136-149`, `web/src/pages/ReportView.tsx:59,108-116`, `web/src/pages/VulnerabilityDetail.tsx:150-162`; `internal/vuln/norm/norm.go:266-330`, `internal/vuln/apps/assessor.go:471`, `internal/vuln/assess/windows.go:435-443,900-907` (verified "important" -> high at `:903` vs `intel/severity.go:131`), `internal/vuln/inventory/windows_state.go:87`.
- **Root cause:** Business definitions of actionable/effective state duplicated in handlers, report export, and UI; normalization/advisory vocabularies evolved separately.
- **Files:** `internal/vuln/api/handlers.go`, `internal/vuln/report/report.go`, `internal/vuln/api/dataset.go`, `internal/vuln/norm/norm.go`, `internal/vuln/apps/assessor.go`, `internal/vuln/assess/windows.go`, `internal/vuln/intel/severity.go`, `internal/vuln/inventory/windows_state.go`, web pages/tests.
- **Fix:** Publish one shared definition/helper for effective applicability, actionable verdicts, and summary counts used by API/export/UI; add UI regression tests for equality. Add explicit Edge Update/system-component rules and vendor-only dictionary fallback; gate the Windows clean note on complete build analysis and disclose hidden-update exclusion; standardize severity mapping (`important → high`) and document exceptions.
- **Benefit:** Consistent decisions across screens and fewer residual false positives/overconfident clean claims.
- **Effort:** M.
- **Dependencies:** P1-7 matching changes.
- **Risks:** Changing counts/notes alters dashboards and historical comparisons; version and document changes; don't rewrite stored historical reports—compute consistently for views and document differences.
- **Acceptance criteria:** Overview/Assets/Vuln detail/ReportView count the same actionable set; `not_affected` excluded from summary/KEV consistently; effective verdict used in warnings; Edge Update does not yield legacy Edge finding; Windows clean note only when build scope complete; severity mapping test exists.
- **Regression tests:** Count parity API/UI tests; analyst verification effective-state test; Edge Update normalization test; Windows uncertain/malformed build note test; severity mapping table test.

### P2-9 — Fix CI/CD governance, supply-chain pinning, and release automation

- **Problem:** Production CI is not governed as a release gate: `master` is unprotected (`gh api` returns 404), issues and Dependabot are disabled, and the post-merge CI run for PR #7 (`0f0fb11`) failed Playwright WebKit (`reports.spec.ts:14 page.goto("/reports")` timeout 45s) even though the PR checks were green. Security workflows install `govulncheck@latest`/`gosec@latest` and use mutable `trivy-action@master`; all workflows use floating major tags; gosec covers only `./internal/vuln/...` (121 files, 0 issues) while the repo-wide scan finds 271 issues across 615 files. There is no release workflow, server image signing/SBOM, race detector job, or automated rollback; last merged branch commits are not validated as a merged-master gate.
- **Evidence:** `.github/workflows/ci.yml`, `.github/workflows/security.yml:30,44,82`; `gh api repos/derekzacharias/clanker/branches/master/protection` -> 404 "Branch not protected"; repo settings show `has_issues:false`, `dependabot_security_updates:disabled`; `gh run list`/`view 50386699065` shows Playwright (webkit) failure; local gosec scoped 0 issues/121 files vs repo-wide 271 issues/615 files; `scripts/deploy-docker4.sh` manual deployment.
- **Root cause:** CI was strengthened for Guard tests but repository governance/release engineering remained manual and inherited from the larger CLI repo.
- **Files:** `.github/workflows/ci.yml`, `.github/workflows/security.yml`, new release workflow, `scripts/deploy-docker4.sh`, docs/release process.
- **Fix:** Protect `master` with required checks + review; pin actions to commit SHAs and install tools at pinned versions; run `go test -race` on Guard packages; expand gosec/govulncheck coverage or explicitly baseline/triage inherited CLI findings; add SBOM/signing/provenance for server image and reproducible release workflow (version all artifacts from a tag); add release smoke checks and rollback automation; fix/flake-retry only documented flaky configs and stabilize WebKit test (explicit wait/ready check); enable branch cleanup and a public issue/security reporting policy.
- **Benefit:** Makes releases auditable, reproducible, and prevent broken master from silently becoming production.
- **Effort:** M–L.
- **Dependencies:** P2-5 deploy/backup; P0-1 signing; release version policy P3-1.
- **Risks:** Triage of 271 inherited findings is noisy; pinning may require periodic update PRs; browser flake must be root-caused, not blanket-retried.
- **Acceptance criteria:** Master protection active with required CI/Security checks; all actions/tools SHA/version pinned; merged-master CI green; race job present; release pipeline builds signed artifacts with SBOM/provenance; gosec scope/triage documented; flaky WebKit test stabilized and repeated passes verified.
- **Regression tests:** CI workflow lint/validation; branch protection check in release runbook; pipeline dry-run producing signed artifacts; repeat Playwright WebKit runs on `/reports`.

### P2-10 — Fix remaining UX state/consistency bugs

- **Problem:** Multiple user flows give wrong state or incomplete recovery: URL filters/CTAs are broken (Vulnerabilities only syncs `q`/`severity`, ignores category/asset/KEV/fix and doesn't update URL on clear; Overview/AssetDetail links unfiltered; Remediation ignores `?tab/?overdue/?state`; Scans/Settings only read `tab` once and never write it back); Scans page fetches once (stale progress, no cancel control) though docs promise live progress/cancel; incomplete/failed scans hide the stored report and contradict backend behavior; Overview ignores remediation/metrics/groups errors and renders zeros; By-upgrade remediation ignores filters/errors, hardcodes GitLab ticketing (fails with GitHub-only), and group actions match exact fixed_version while desktop groups merge versions; destructive admin actions (revoke/remove endpoint, delete account, deploy/rollback proposal, remove AI credential) execute on one click without confirmation.
- **Evidence:** `web/src/pages/Vulnerabilities.tsx:28-50,93-101`; `Overview.tsx:28-31,70-78,212,221,230,514`; `AssetDetail.tsx:101`; `Remediation.tsx:100,119-150,242-257,345-362,391,435`; `Scans.tsx:24-26,41-58`; `Settings.tsx:27-36,611-642`; `NewScan.tsx:710-721`; `AccessPanel.tsx:193-200`; `Improvement.tsx:165-173`; `AISettings.tsx:308-311`; `internal/vuln/api/remediation.go:323-324,689-698`; `internal/vuln/remediate/store.go:1090-1110`.
- **Root cause:** Page-level state/URL handling was implemented per screen without a shared URL-state hook; error states and ticketing provider abstraction were added unevenly.
- **Files:** `web/src/pages/Vulnerabilities.tsx`, `Overview.tsx`, `AssetDetail.tsx`, `Remediation.tsx`, `Scans.tsx`, `Settings.tsx`, `NewScan.tsx`, `web/src/components/AccessPanel.tsx`, `Improvement.tsx`, `AISettings.tsx`; `internal/vuln/api/remediation.go`; e2e tests.
- **Fix:** Central `useUrlState` parsing/syncing all filter/tab params and reacting to location changes; make cross-page CTAs round-trip; poll active scans and add cancel per running job; link to partial report when `report_id` exists with clear incomplete wording; explicit error/unknown states on Overview and groups; pass filters to groups, render errors, use provider-neutral ticket API, act by group item IDs; add confirm dialogs naming target/consequence for destructive actions.
- **Benefit:** Users can trust navigation, cancellation, partial evidence, and empty/error states; prevents accidental destructive actions.
- **Effort:** M.
- **Dependencies:** P2-12 API/provider consistency; ticketing provider API already exists.
- **Risks:** URL schema changes break bookmarks if aliases not kept; confirmation dialogs add clicks to legitimate workflows; group API shape changes need compatibility.
- **Acceptance criteria:** Overview/AssetDetail links land with correct filters; reload preserves all filters/tabs; clear filters updates URL; Scans updates progress and cancels; failed incomplete scan exposes report link; Overview shows errors not zeros; groups respect filters/errors and GitHub ticketing works; destructive actions require confirmation; e2e covers each flow.
- **Regression tests:** Playwright flows for deep links, filter reload/clear, Scans cancel, incomplete report link, Overview injected 500 error state, remediation group actions/GitHub ticket panel, confirmation dialogs; unit tests for URL hook.

### P2-11 — Complete detection coverage roadmap and make limitations explicit

- **Problem:** Several documented detection gaps remain that can produce false negatives if users assume full coverage: per-binary Windows file-version checks are not implemented (a partially installed update with old DLLs is not detected), pending reboot is not detected, offline `wsusscn2.cab` import is not implemented, .NET/component product mapping is limited, and containerd/remote image registries/RPM image scanning are unsupported. The 2026-12 Windows VM test could not actually remove KB5068865 (WUSA exit 87, DISM `0x800f0905`/CBS_E_NO_ACTIVE_EDITION); post-removal validation used a controlled replay with real captured inventory and MSRC data instead.
- **Evidence:** `docs/WINDOWS.md:211` offline catalog limitation; `docs/quality/WINDOWS-VULNERABILITY-DETECTION.md:205-206` per-binary/wsusscn2/pending reboot limitations; `docs/VULN.md:281` mTLS/keychain gaps, `docs/VULN.md:493,559,607` RPM/containerd/remote registry gaps and stale "ticketing planned" wording; `docs/quality/WINDOWS-VULNERABILITY-DETECTION.md` VM validation notes; `docs/quality/FUNCTIONAL-ASSURANCE-MATRIX.md` known limitations.
- **Root cause:** Detection depth was built incrementally with explicit scope boundaries; some limitations are acceptable if surfaced, others need roadmap.
- **Files:** `docs/WINDOWS.md`, `docs/VULN.md`, `internal/vuln/assess/windows.go`, `internal/vuln/inventory/windows_state.go`, `internal/vuln/sbom/image.go`, scanner code, UI diagnostic card, tests/fixtures.
- **Fix:** Make all unsupported/partial scopes explicit in scan coverage, report diagnostics, UI, and exports; add per-binary/file-version checks for Windows binaries where signed metadata is reliable and a pending-reboot signal (CBS/WU registry) to qualify build evidence; ingest signed offline `wsusscn2.cab`; map .NET/component products; extend container formats/registries. Re-run a genuine live KB uninstall/reopen validation on a removable-LCU image and record it.
- **Benefit:** Reduces false negatives/overconfidence and closes the gap between documented and actual coverage.
- **Effort:** L–XL.
- **Dependencies:** P1-8 MSRC matching; P2-7 container SBOM; test infrastructure for live Windows VM.
- **Risks:** Per-binary checks increase scan time/complexity; wsusscn2 parser needs updates; live validation requires a VM image where LCU can be removed.
- **Acceptance criteria:** Every known limitation appears in scan diagnostics/limitations (not just docs); pending reboot and partial-install detection tested; offline catalog path tested; genuine uninstall/reinstall lifecycle validated live or explicitly marked blocked with reproducible reason.
- **Regression tests:** Windows partial-install/pending-reboot fixtures, wsusscn2 fixture, .NET mapping tests, live validation record, coverage-limitation snapshot tests.

### P2-12 — Fix API/frontend contract drift, request resilience, and frontend performance budgets

- **Problem:** The frontend API client is 1,832 lines of hand-written types with no OpenAPI/schema generation; several fields drift (`agent_version` read by Settings but absent from `/api/agents`; `coverage_notices` read by AssetDetail but absent from API; `managed_note` claims no remote command channel while endpoint scans exist); automation run ignores JSON decode errors and trusts request `mode` over saved policy; GitLab lifecycle errors return code `github_error`; lists silently truncate without notices despite docs promises. `fetch` has no timeout/AbortController; the production bundle is 609.49 kB JS (177.40 kB gzip) with a >500 kB chunk warning and no code splitting (docs claim 376 kB/116 kB); no ESLint, only `tsc --noEmit`.
- **Evidence:** `web/src/lib/api.ts` 1,832 lines, `:872` fetch without signal; `web/src/pages/Settings.tsx:678` vs `internal/vuln/api/handlers.go:1315-1335`; `web/src/pages/AssetDetail.tsx:31` vs `handlers.go:492-505`; `handlers.go:1407-1408`; `internal/vuln/api/ai.go:441,453-460`; `internal/vuln/api/ticketing.go:682`; `handlers.go:799,804,1048` and `AssetDetail.tsx:178` truncation; `docs/UI.md:294-301`; `/tmp/assess-build.log` bundle sizes and Vite chunk warning (verified); `web/package.json` scripts (no lint beyond tsc).
- **Root cause:** Separate hand-maintained frontend contract; fetch helper lacked cancellation; UI grew without bundle/lint budgets.
- **Files:** `web/src/lib/api.ts`, `web/src/lib/useUrlState`/hooks, `web/src/pages/*`, `web/src/components/*`, `internal/vuln/api/*.go`, `web/package.json`, `web/vite.config.ts`, `docs/UI.md`.
- **Fix:** Publish an OpenAPI/schema (or generate TypeScript types from Go model tags) and add contract tests for fields the UI reads; add timeout + AbortController to request/download helpers and cancel on unmount; add error boundaries where missing; fix `agent_version`/`coverage_notices`/`managed_note` drift; validate automation request/mode; use provider-neutral error codes; add pagination/truncation notices; lazy-load routes/charts to bring main chunk under an agreed budget; add ESLint/format check in CI.
- **Benefit:** Prevents runtime undefined fields and hanging requests; makes the UI cheaper to load and maintain.
- **Effort:** M.
- **Dependencies:** P2-10 for UI state fixes; build pipeline.
- **Risks:** OpenAPI generation may be a large refactor for 1,800 lines of client; lazy loading can delay first paint if over-split; contract tests need fixture maintenance.
- **Acceptance criteria:** Contract test fails if a field read by UI disappears from API; fetch aborts on timeout/unmount; all truncated lists disclose cap; settings/agent fields render correctly; main JS chunk below agreed budget (e.g. <300 kB gzip) or documented lazy chunks; lint script in CI.
- **Regression tests:** API schema/contract tests; frontend unit tests for timeout/abort; Playwright truncation/error-state tests; bundle size check in CI.

---

## P3 — Low priority / hygiene

### P3-1 — Reconcile documentation, version stamps, and stale release claims

- **Problem:** Documentation and version identifiers disagree with the code and live deployment. README install examples pin agent v0.1.0/v0.1.4 and release URLs differ from current v0.4.25/0.4.27; `docs/VULN.md` still says releases live under `bgdnvk/clanker` v0.1.0 and that several implemented features are "still not implemented"; `docs/UI.md` claims no endpoint commands/offline queue/single operator/no roles and a 376 kB bundle (actual 609.49 kB JS), lists an outdated page set; `docs/BACKLOG.md:267` says vendor-neutral ticketing is open/deferred though implemented; `docs/quality/FUNCTIONAL-ASSURANCE-MATRIX.md:138` says server 0.15.56 while live health reports 0.15.57; `docs/DEPLOYMENT.md` uses 0.1.8/0.1.7; `docs/TESTING.md` quotes 112 Chromium, 33 Vitest, 93 Go tests vs actual 133 passed/5 skipped, 148 Vitest, 677 Go tests; web package version is 0.1.0, CLI default Version is `dev`, server 0.15.57 and agent 0.4.25 use separate schemes. Local `gofmt -s -l .` flags inherited `cmd/security.go` despite CI Lint passing (toolchain/version check needed).
- **Evidence:** `README.md:148-178`; `docs/VULN.md:281,515-524,559`; `docs/UI.md:294-305`; `docs/BACKLOG.md:267`; `docs/quality/FUNCTIONAL-ASSURANCE-MATRIX.md:138`; `docs/DEPLOYMENT.md:24-25`; `docs/TESTING.md` latest results; `web/package.json:4` version `0.1.0`; `cmd/root.go:29` `Version="dev"`; live health 0.15.57; `gofmt -s -l .` -> `cmd/security.go`.
- **Root cause:** Fast feature/release cadence with version details updated by hand in several independent places; no doc/version check.
- **Files:** `README.md`, `docs/*.md`, `docs/quality/*.md`, `web/package.json`, `cmd/root.go`, `scripts/*`.
- **Fix:** Establish one authoritative version source (release tag/build metadata; stamp server/web/agent/docs from it); update all stale docs/commands and clearly separate implemented vs planned/known limitations; regenerate `docs/TESTING.md` results from CI or link live checks; add CI script that checks install URLs/version references, docs build/links, and `gofmt` with pinned toolchain; fix or document gofmt toolchain discrepancy.
- **Benefit:** Operators follow correct install/upgrade instructions; docs become trustworthy for audits and onboarding.
- **Effort:** S–M.
- **Dependencies:** Release pipeline P2-9.
- **Risks:** Broad doc edits can go stale again without automated checks; avoid rewriting historical release notes.
- **Acceptance criteria:** No tracked doc references obsolete release tags/repo paths unless historically labeled; UI doc matches actual bundle/pages/features; testing doc generated/validated; `gofmt` check matches CI; version command reports build/tag consistently.
- **Regression tests:** CI docs/version consistency checker; link check; `gofmt`/lint job; snapshot of bundle size budget.

### P3-2 — Polish agent offline queue behavior and compatibility negotiation

- **Problem:** When the offline queue is full, `report.go` returns on `EnqueueDelivery` error before draining already queued reports; legacy `Enqueue`/`trim` can evict the oldest unacknowledged reports. Server/agent do not negotiate protocol/capability versions; older/newer fields can be ignored silently on schema changes.
- **Evidence:** `internal/vuln/agent/queue.go:116-129,173-197` full check + trim eviction; `cmd/clanker-guard-agent/report.go:239-250` returns before drain on queue error; `internal/vuln/agent/agent.go` report headers/version claims but no compatibility enforcement; `internal/vuln/api/fleet.go` accepts JSON without protocol version check.
- **Root cause:** Queue congestion path prioritized new report over recovery; protocol evolution assumed backward-compatible JSON.
- **Files:** `internal/vuln/agent/queue.go`, `cmd/clanker-guard-agent/report.go`, `internal/vuln/agent/agent.go`, `internal/vuln/api/fleet.go`, queue/delivery tests.
- **Fix:** Always attempt to drain existing queued reports before rejecting a new enqueue; never evict unacknowledged deliveries (return capacity error and alert operator/status); expose queue depth/full state in agent status/doctor; add protocol version/capability headers and server-side min/max compatibility with clear rejection/telemetry and upgrade guidance instead of silent field drops.
- **Benefit:** Preserves evidence during outages and avoids silent incompatibility during rolling upgrades.
- **Effort:** M.
- **Dependencies:** Agent status/reporting; release process.
- **Risks:** Holding unlimited reports can fill disk; enforce safe cap with drop policy that is explicit and observable, not silent; compatibility gate must permit bootstrap/older agents during rollout.
- **Acceptance criteria:** Full queue still drains old reports; no unacknowledged report evicted silently; queue full visible; incompatible protocol version yields clear error; mixed-version lab upgrade documented/tested.
- **Regression tests:** Queue-full drain test; eviction regression; protocol version mismatch API/agent tests; doctor/status queue-state test.

### P3-3 — Fix accessibility/UI resilience gaps and flaky browser tests

- **Problem:** Remaining UI quality issues: automation and AI fields lack bound labels/ids; trend chart hit targets set inline `outline: none` removing keyboard focus; custom tabs lack `aria-controls`/tabpanel semantics; unguarded `localStorage` calls can crash pages when storage is blocked; feedback/sync history failures render as empty lists; UX audit open items (raw API conflict messages, settings key hints, state glossary); Playwright master run failed WebKit on `/reports` navigation timeout, and 5 fixture-conditional tests skip without a deterministic fixture guarantee.
- **Evidence:** `web/src/components/IssueAutomation.tsx:176-223`, `AISettings.tsx:320-327`; `web/src/components/charts/VulnerabilityTrendChart.tsx:394,410`; `web/src/pages/Scans.tsx:41-58`, `Remediation.tsx:242-257`; `FeedbackPanel.tsx:60,74,96-101`, `Improvement.tsx:57`, `IntelligenceSync.tsx:159-161`; `docs/ux-clarity-audit.md` open items; local Playwright 133 passed/5 skipped; master CI run 50386699065 failed WebKit `reports.spec.ts:14`.
- **Root cause:** Accessibility polish and error-state handling lagged page features; conditional e2e skips and timing assumptions allowed browser flake.
- **Files:** those components/pages, `web/e2e/*.spec.ts`, `web/playwright.config.ts`.
- **Fix:** Add labels/ids and visible focus states; implement proper tab semantics; safe storage wrapper with try/catch and visible error/unknown states; close UX audit open items; make critical fixtures deterministic so conditional skips disappear or are explicitly non-blocking; root-cause WebKit `/reports` load timeout (wait for ready selector/network idle-free readiness endpoint) and run repeat stress before relaxing timeouts.
- **Benefit:** Better keyboard/screen-reader usability, fewer blank/false-empty states, reliable multi-browser CI.
- **Effort:** S–M.
- **Dependencies:** P2-10/P2-12.
- **Risks:** Stricter focus styling/contrast must respect design system; deterministic fixtures may grow setup time; flake fix must not mask real hangs.
- **Acceptance criteria:** Axe zero serious/critical remains; new controls have labels; chart focus visible; blocked localStorage does not crash; history errors visible; zero unexplained skipped critical e2e tests; 10 consecutive WebKit `/reports` runs pass.
- **Regression tests:** axe/keyboard e2e tests; blocked-storage unit tests; deterministic fixture e2e; repeated WebKit run in CI smoke.

### P3-4 — Add operational metrics, tracing, and audit export

- **Problem:** Operational observability is mostly logs plus an audit table: no request IDs/tracing, no counters/gauges/histograms for ingest latency, DB lock/busy errors, scan queue depth/duration, sync age/failures, snapshot size/build age, agent fleet online/offline, or alerting. Audit is viewable via UI but lacks signed export/SIEM shipping and retention policy.
- **Evidence:** `internal/vuln/api/api.go` middleware sets security headers only; structured logs exist (`s.log`) and audit (`internal/vuln/api/audit.go`); `/api/metrics` is remediation metrics (`internal/vuln/api/handlers.go`), not operational Prometheus; `docs/VULN.md` notes no telemetry; no OpenTelemetry/request-id code.
- **Root cause:** Observability was sufficient for interactive lab debugging, not for production fleet SLOs.
- **Files:** `internal/vuln/api/api.go`, `maintenance.go`, `syncregistry.go`, `handlers.go`, `internal/vuln/intel`, new metrics package, docs/runbook.
- **Fix:** Add structured request IDs and latency/error logs; expose authenticated `/metrics` (or pusher) with RED metrics and domain gauges (fleet state, sync freshness, DB size/WAL, queue/backlog, snapshot age, derivation failures); optional OpenTelemetry traces; audit export signed/JSONL + SIEM webhook; retention/rotation; alert thresholds for stale feeds, failed syncs, DB busy, backlog growth, agents offline.
- **Benefit:** Operators detect degradation proactively; investigations become faster.
- **Effort:** M.
- **Dependencies:** P2-6 readiness; P1-1 outbox metrics.
- **Risks:** Metrics cardinality (host labels) can explode; protect metrics endpoint; don't expose sensitive hostnames publicly.
- **Acceptance criteria:** `/metrics` reports core counters/gauges with bounded cardinality; request IDs correlate logs; stale feed/failed sync alerts documented; audit export verifies signature and round-trips; dashboards/runbook exist.
- **Regression tests:** Metrics endpoints/handler tests, cardinality guard test, request-ID middleware test, audit export format/signature test.

### P3-5 — Repository and process hygiene

- **Problem:** Governance/process weaknesses: `master` is unprotected; repository issues are disabled; Dependabot security updates disabled; stale draft PR #1 remains open since 2026-12-13 with failing untriaged checks (per its body); 13 commits from four authors total, effectively single-maintainer review; no public security policy/issue tracker; inherited CLI dominates the repo (319k Go lines vs ~75k Guard lines; CI security gate scans only ~18% of code); repo-wide gosec has 271 medium+ findings; build matrix builds only Darwin CLI binaries; `gofmt` local/CI discrepancy; no ADRs for key architecture decisions (derived state/outbox, read model, Windows detection precedence).
- **Evidence:** `gh api repos/derekzacharias/clanker` (`has_issues:false`, dependabot disabled, secret scanning enabled); branch protection 404; PR #1 draft open/stale; `git shortlog -sn HEAD` (137 + 13 + 10 + 1 commits); repo line counts (Go 318,957 total; Guard 233 files/74,798 lines; web 19,781 lines); `gosec` 271 issues/615 files; `.github/workflows/ci.yml` build matrix only darwin; `gofmt -s -l .` reported `cmd/security.go`.
- **Root cause:** Guard grew inside an inherited public CLI repository with lightweight personal-project process; governance did not scale with security product maturity.
- **Files:** repository settings (GitHub), branch cleanup, workflows, docs/ADRs, triage docs.
- **Fix:** Enable branch protection/required checks, issue tracker or documented external tracker policy, Dependabot/security advisories, CODEOWNERS/security contact; close/merge stale PR #1 and delete stale branches; either split Guard into a dedicated repository/module or cordon it with CODEOWNERS/path-scoped CI and a documented boundary; triage/baseline repo-wide gosec; add ADRs for architecture decisions; include Linux/Windows server build artifacts in CI matrix.
- **Benefit:** Reduces operational/security risk and makes ownership, review, and architecture decisions legible.
- **Effort:** S–M (process) / XL (repo split if chosen).
- **Dependencies:** P2-9 CI governance.
- **Risks:** Repository split is disruptive; first decide product boundary with maintainers; disabling/altering issues affects users.
- **Acceptance criteria:** Branch protection active; stale PR/branches resolved; issue/security policy documented; CODEOWNERS/path gates in place or split plan approved; ADRs merged; CI build matrix covers supported server/agent targets; gosec baseline scheduled.
- **Regression tests:** CI governance checks (required workflow config), stale-branch report, doc links/ADRs checklist in release template.
