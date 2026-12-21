# ADR 0002 — Materialized read model in SQLite for dashboard reads

- **Status:** Accepted (2026-12-21)
- **Context:** Computing overview, asset and finding views by parsing every
  report JSON on each request did not scale to fleets of 10,000 endpoints.
- **Decision:** Maintain rebuildable projection tables (`read_model_hosts`,
  `read_model_findings`, `read_model_finding_rows`, analyst/pending/meta) in the
  same SQLite file. `SaveRun` marks a host pending in the same transaction;
  read handlers project pending hosts in bounded batches before answering. If
  projection lags, `/api/overview` returns `503 read_model_lag` rather than a
  misleading zero. A 10-10,000 endpoint harness and published results
  (`docs/quality/READ-MODEL-SCALE.md`) verify the SLOs. Analyst
  applicability overlays are joined at read time so review verdicts remain the
  authority.
- **Consequences:** Reads are index-backed and resilient to crashes; the
  projection is disposable and can be rebuilt from `runs`. The materialized
  tables add write amplification during ingest, which must stay inside the scan
  worker budget. PostgreSQL remains a future adapter decision, not a hidden
  dependency of this design.
