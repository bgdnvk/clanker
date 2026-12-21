# Observability, metrics and audit shipping

Clanker Guard exposes a small operational surface without third-party agents.
Everything is authenticated and uses bounded labels: no hostnames, usernames,
URLs, paths or query strings appear in metrics.

## Request correlation

Every HTTP response carries `X-Request-ID`. A well-formed client value
(`[A-Za-z0-9._-]{1,64}`) is echoed; otherwise the server generates one. Access
logs (and panic/5xx warnings) include the same `request_id`, `method`, `path`,
`status` and `duration_ms`, so a browser response or reverse-proxy log can be
matched to the structured server log.

## Prometheus scrape endpoint

`GET /api/operations/metrics` returns Prometheus text (`version=0.0.4`). It
requires an administrator session or `X-Guard-Token`; viewers/operators receive
403. It is separate from `GET /api/metrics`, which is the remediation-process
metrics consumed by the dashboard.

Core metrics:

| Metric | Type | Meaning |
|---|---|---|
| `clanker_guard_up` | gauge | 1 while the server process is serving |
| `clanker_guard_uptime_seconds` | gauge | process uptime |
| `clanker_guard_http_requests_total{method,status_class}` | counter | HTTP requests since process start (method/class bounded) |
| `clanker_guard_http_request_duration_seconds_{bucket,count,sum}` | histogram | request latency |
| `clanker_guard_agents{state="active|revoked|online"}` | gauge | fleet counts (no host labels) |
| `clanker_guard_scan_jobs{status}` | gauge | scan jobs by state |
| `clanker_guard_runs_total` | gauge | stored assessments |
| `clanker_guard_latest_run_timestamp_seconds` | gauge | newest assessment time |
| `clanker_guard_derivations{status}` | gauge | outbox pending/failed/done |
| `clanker_guard_db_size_bytes`, `clanker_guard_db_wal_size_bytes` | gauge | SQLite file and WAL size |
| `clanker_guard_intel_records{source}` | gauge | cached advisories/KEV/EPSS records |
| `clanker_guard_intel_last_sync_timestamp_seconds{source}` | gauge | last recorded sync per normalized source |
| `clanker_guard_intel_snapshot{state="building"}` | gauge | snapshot build state |
| `clanker_guard_intel_snapshot_size_bytes`, `clanker_guard_intel_snapshot_age_seconds` | gauge | current snapshot size/age |

Example scrape with the deployment token:

```bash
curl -fsS -H "X-Guard-Token: $CLANKER_GUARD_TOKEN" \
  https://guard.example/api/operations/metrics
```

## Alert thresholds (runbook)

These are recommended starting points; tune them to the deployment's scan
cadence. The dashboard already surfaces the same conditions on Overview,
Settings and `/api/health`/`/api/ready`; metrics let an external monitor page on
them before someone opens the UI.

| Condition | PromQL / signal | Action |
|---|---|---|
| Auth/DB/derivation failure | `/api/ready` not ready, or `clanker_guard_derivations{status="failed"} > 0` | Check server logs and Settings -> General repair banner; duplicate report upload retries derivation |
| Stale vulnerability intelligence | `time() - clanker_guard_intel_last_sync_timestamp_seconds{source=~"kev|nvd|msrc"} > 36*3600` | Settings -> Intelligence: refresh failed/scheduled sync; check outbound access |
| No fresh scans | `time() - clanker_guard_latest_run_timestamp_seconds > 7*86400` | Check scan schedules and endpoint agents; scan/produce a report |
| Fleet unreachable | `clanker_guard_agents{state="online"} < clanker_guard_agents{state="active"}` for > 15m | Check agent service/watcher status and server connectivity |
| Disk growth | `clanker_guard_db_wal_size_bytes > 512*1024*1024` or free disk < 1 GiB | Check long read/write transaction, retention/backup settings; see docs/DEPLOYMENT.md |
| HTTP server errors | `sum(rate(clanker_guard_http_requests_total{status_class="5xx"}[5m])) > 0` | Correlate `X-Request-ID` with server logs; check `/api/ready` |
| Snapshot stale | `clanker_guard_intel_snapshot_age_seconds > 48*3600` | Check intelligence sync and snapshot build logs |
| Scan failures/incomplete | `clanker_guard_scan_jobs{status="failed"} > 5` in a day | Review the incomplete report and coverage limitations |

## Audit export and SIEM shipping

`GET /api/audit/export` is administrator-only and returns the hash-chained audit
diary with `head_hash` and an HMAC-SHA256 signature over the exported payload
(`signature: "hmac-sha256:..."`). The signing key is derived from the server's
`secretbox` key (`CLANKER_GUARD_SECRET_KEY` or the 0600 `secrets.key` file) and
never leaves the host. The chain is verified on export and every entry carries
`prev_hash`/`hash`.

For newline-delimited JSON (one entry per line, suitable for SIEM ingestion):

```bash
curl -fsS -H "X-Guard-Token: $CLANKER_GUARD_TOKEN" \
  "https://guard.example/api/audit/export?format=jsonl" \
  -o clanker-audit-$(date -u +%Y%m%dT%H%M%SZ).jsonl
```

The JSONL response carries `Content-Type: application/x-ndjson`,
`X-Guard-Audit-Signature` (HMAC over the exact response bytes) and
`X-Guard-Audit-Head-Hash`. Verify the signature with the same secretbox key via
`internal/secretbox.VerifyMAC` (or the server test helper) before forwarding to a
SIEM; ship on a timer from a host that can reach the dashboard and the SIEM
collector, for example:

```cron
*/15 * * * * curl -fsS -H "X-Guard-Token: $TOKEN" https://guard.example/api/audit/export?format=jsonl | curl -fsS -X POST -H "Content-Type: application/x-ndjson" --data-binary @- https://siem.example/ingest/clanker
```

Retention: audit rows are not auto-deleted by the assessment retention sweep;
they remain in `intel.db` and are included in database backups. Export and
archive them before applying any database retention or restoring a trimmed copy.
Paged browsing is available at `GET /api/audit` with `action`/`actor`/`limit`
filters in the Administration -> Audit log tab.
