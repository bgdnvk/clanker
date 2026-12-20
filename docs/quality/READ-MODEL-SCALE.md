# Read model and fleet-scale validation (P1-11)

Date: 2026-12-19  
Baseline: branch `feature/windows-fp-and-ticketing`, HEAD `b542f9e` plus the P0/P1-11 implementation in the working tree.  
Harness: `scripts/loadtest-read-model.sh` → `TestReadModelScale` in `internal/vuln/api/readmodel_load_test.go`.  
Raw machine-readable results: `docs/quality/read-model-scale-results.txt`.

## What changed

Before this work every dashboard read (`/api/overview`, `/api/assets`, `/api/assets/{host}`, `/api/vulnerabilities`, `/api/vulnerabilities/{id}`, and other consumers) called `buildDataset`, which walked every stored run, parsed the latest and prior report JSON for every host, and built/sorted the entire fleet in memory on each request. SQLite serialized writes on one connection and no load test existed.

The implementation adds a durable, rebuildable materialized read model in the existing SQLite database:

- `read_model_hosts`: one compact projected row per host with summary/package JSON, precomputed facet/asset/overview aggregates, app coverage aggregates, and limitations/errors/incomplete arrays.
- `read_model_findings`: one narrow indexed row per finding (host, CVE, asset, product, version, ecosystem, severity, affected/effective, category, KEV, fixed version, source, advisory ID, risk/EPSS scores, first seen, search text).
- `read_model_finding_rows`: full finding JSON separated from the narrow filter/sort index so filtering and counting do not read large row payloads.
- `read_model_analyst`: analyst-verified effective applicability overlay synchronized from the improvement store; SQL filters/facets/aggregates use it without rewriting scanner evidence.
- `read_model_pending`: durable dirty-host outbox. `SaveRun` marks the host pending in the same transaction/connection as the report write. Reads project pending hosts in batches of 100 (single transaction per batch), then clear the pending rows and bump a generation counter. A projection failure leaves the host pending with `attempts` and `last_error`; read handlers return HTTP 503 `read_model_lag` and `/api/meta` reports `read_model.ready=false`, `pending`, and `last_error` instead of silently returning zeros.
- A `runs(host, finished_at DESC, id DESC)` index was added; without it per-host projection was O(all runs) and 1,000 endpoints took ~19 seconds. With the index it takes ~3.7 seconds.
- `/api/vulnerabilities` filters, sorts, counts, facets and paginates in SQL; facets and `/api/assets` use the host aggregate columns; `/api/overview` aggregates host columns plus a top-8 priority query; asset/finding detail load only one projected host/finding. `buildDataset` remains available for lower-frequency consumers and is backed by the materialized tables.

## Published load results

Run command:

```bash
CLANKER_GUARD_LOAD_TEST=1 CLANKER_GUARD_LOAD_SIZES=10,100,1000,10000 \
CLANKER_GUARD_LOAD_SAMPLES=3 CLANKER_GUARD_LOAD_REPORT=/tmp/load-full.txt \
go test ./internal/vuln/api -run '^TestReadModelScale$' -count=1 -timeout=600s -v
```

Environment: local Linux (8 vCPU Intel Xeon X5660), `modernc.org/sqlite`, temp filesystem, one server process, `DisableBackgroundJobs=true`, `Now` fixed. Synthetic fleet: 10 findings per endpoint (100 / 1,000 / 10,000 / 100,000 findings respectively), 4 severity classes, KEV on first finding, confirmed/needs-investigation mix. Report ingestion used real `intel.Store.SaveRun` (transactional run + pending outbox row); projection used the real `ensureReadModel` batch projector; HTTP latency measured with real `httptest.NewServer` requests (3 samples per path in the published run; percentiles are therefore nearest-rank over 3 samples).

Agent-fleet steady-state harness (`TestAgentFleetSteadyState`, same report file):

```bash
CLANKER_GUARD_LOAD_TEST=1 CLANKER_GUARD_AGENT_LOAD_AGENTS=10000 \
CLANKER_GUARD_LOAD_REPORT=docs/quality/read-model-scale-results.txt \
go test ./internal/vuln/api -run '^TestAgentFleetSteadyState$' -count=1 -timeout=180s -v
```

Result: 10,000 agents enrolled directly in 20.9 s, then 64 concurrent HTTP workers performed one `POST /api/agents/checkin` and one `POST /api/agents/tasks/claim?wait=0` per agent. Check-in p50/p95 **44.8 / 125.5 ms**; claim p50/p95 **123.2 / 240.0 ms**; zero HTTP or SQLite-busy errors. This validates steady-state request/write serialization at 10k agents; it does **not** hold 10,000 simultaneous 25-second long-poll claim connections (documented remaining gate).

| Endpoints | Findings | Ingest (SaveRun all) | Projection | Overview p50 / p95 | Assets p50 / p95 | Vulnerabilities p50 / p95 | Filtered page p50 / p95 | Asset detail p50 / p95 | Finding detail p50 / p95 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 100 | 11 ms | 35 ms | 9.3 / 13.0 ms | 1.7 / 1.8 ms | 5.4 / 6.7 ms | 2.0 / 2.3 ms | 3.8 / 5.0 ms | 1.5 / 1.6 ms |
| 100 | 1,000 | 114 ms | 303 ms | 13.3 / 21.3 ms | 2.7 / 3.5 ms | 7.8 / 10.4 ms | 7.4 / 8.7 ms | 3.8 / 4.1 ms | 1.7 / 3.0 ms |
| 1,000 | 10,000 | 1,002 ms | 3,779 ms | 76.9 / 82.3 ms | 17.5 / 23.9 ms | 57.2 / 60.1 ms | 58.2 / 60.7 ms | 4.9 / 6.0 ms | 2.0 / 2.0 ms |
| 10,000 | 100,000 | 9,752 ms | 46,553 ms | 700.1 / 711.1 ms | 239.8 / 255.0 ms | 556.5 / 570.8 ms | 536.0 / 549.1 ms | 4.7 / 7.3 ms | 2.0 / 2.2 ms |

All runs verified `read_model_hosts == endpoints`, `read_model_findings == endpoints × 10`, and `read_model_pending == 0` after projection (no lost reports). The harness enforces SLO thresholds: p95 < 1,000 ms for up to 1,000 endpoints and < 2,000 ms at 10,000 endpoints for every measured read path. The 10,000-endpoint run passes with substantial headroom (worst p95 711.1 ms overview; 570.8 ms vulnerabilities).

## Failure/recovery and concurrency coverage

- `TestReadModelProjectionFailureIsVisibleNotZeros`: corrupt stored report + pending outbox row makes `/api/vulnerabilities` and `/api/assets` return 503 `read_model_lag`; `/api/meta` shows `ready=false`, `pending>=1`, non-empty `last_error`; after repairing the report, the next read projects it and clears the lag.
- `TestReadModelProjectsOnIngestAndPaginationContract`: real SaveRun marks pending; reads project; pagination/filters/sorts/facets/asset aggregates/detail/meta verified; generation advances and pending clears.
- `TestReadModelAnalystOverlayUpdatesSQLViews`: analyst state changes filter applicability and asset counts without rewriting scanner evidence.
- `TestReadModelConcurrentWritesAndReads`: 20 concurrent report writers plus concurrent overview/assets/vulnerabilities/meta readers complete without errors; final read shows all 20 hosts and zero pending.
- `BenchmarkReadModelVulnerabilityQuery`: 1,000 hosts / 5,000 findings query benchmark in CI (`go test -bench`).

## Capacity statement and remaining limits

- **SQLite path validated to 10,000 endpoints / 100,000 findings** for read APIs with <1 s worst p95. Initial backfill/projection is ~47 s for 10,000 stored reports (one-time upgrade/restart; incremental report projection is a single host ~5 ms + transaction sync). Report ingest without projection ran ~1,300 reports/s in this synthetic harness.
- The load harness measures real HTTP handlers, SQLite, JSON encoding/decoding and read-model projection. The agent harness used `wait=0` (no held long-poll); 10,000 simultaneous 25-second held claim connections and PostgreSQL were not exercised. Those remain the next capacity gates before claiming production fleet readiness; documented limits: single SQLite writer and no PostgreSQL adapter.
- `TestReadModelConcurrentIngestAndScan` exercises concurrent `SaveRun` ingestion, real local `scan.Run` processes sharing the cache (separate SQLite pools), and concurrent overview/assets/vulnerabilities HTTP reads; reports are not lost and no SQLite-busy or 5xx errors occur.
- **Retention and scan concurrency (P1-9/P1-11 follow-ups):** stored raw assessments are pruned by default after 365 days (`--retention-days`, `-1` keeps everything); trend snapshots and remediation work items survive pruning, and the read model is refreshed after a prune. Local scans are bounded by `MaxConcurrentScans` (default 4, configurable). Persistent report-derivation failures are tracked in a durable outbox and surfaced through `/api/meta`, `/api/health` and repair sweeps.
- Memory is bounded for list/detail/overview endpoints by page size and host aggregate rows; the compatibility `buildDataset` path used by a few lower-frequency endpoints (ticketing, ask, improvement views) still loads all projected hosts/findings and should be migrated to direct queries when those paths get fleet-scale tests.
