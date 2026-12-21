# ADR 0001 — Derive remediation, trends and diagnostics through a durable outbox

- **Status:** Accepted (2026-12-21)
- **Context:** Uploading a report used to trigger best-effort derivation in the
  request path. A crash, timeout or transient SQLite lock after saving the run
  left remediation, trend snapshots and Windows diagnostics stale with no retry
  path, while operators saw a successful upload.
- **Decision:** `runs` and a `report_derivations` outbox row commit in the same
  transaction. Derivations are idempotent and processed after the response by a
  worker, at startup, on a 5-second repair loop, on maintenance and on duplicate
  uploads. Failed rows remain visible in `/api/meta.derivations`, `/api/health`
  (`status: degraded`) and the Settings repair banner.
- **Consequences:** Uploads stay fast and durable; derived screens converge even
  after crashes. Retries must be safe for partial writes, so each derivation
  upserts canonical rows and never trusts in-memory-only report state. Operators
  get an explicit failed/pending count instead of silent staleness.
