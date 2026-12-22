# Deployment

Clanker Guard runs as a container on **docker4** (`192.168.20.6`), published on
port **8787**. Public access terminates TLS at **Nginx Proxy Manager** and forwards
to that port. Everything below is the supported path; there is no manual image
building step.

```
browser ──https──► Nginx Proxy Manager ──http──► docker4:8787 (container clanker-guard)
agent   ──https────────────────────────────────► same endpoint, /api/agents/*
```

## The loop

Every change follows the same four steps — deploy and record travel together:

```bash
# 1. change + test
cd ~/clanker-guard
go test ./internal/vuln/... ./cmd/... 
cd web && npm run build && cd ..

# 2. deploy to docker4 (builds static binary + UI, ships, restarts, verifies)
./scripts/deploy-docker4.sh --version 0.15.66 \
    --release-base https://github.com/derekzacharias/clanker-guard-agent/releases/download/v0.4.30

# 3. verify from the inside and the outside
curl -sS http://127.0.0.1:8787/api/health
curl -sS https://<public-host>/api/health

# 4. record it
git add -A && git commit -m "..." && git push origin "$(git rev-parse --abbrev-ref HEAD)"
```

`scripts/deploy-docker4.sh` runs the test suite, builds `CGO_ENABLED=0`, ships
`clanker` + `web/dist` + a CA bundle, rebuilds the image with `--no-cache`,
restarts the container, then **fails the deploy** unless `/api/health` reports the
version you asked for, `/login` is 200 and `/api/agents` is 401. It can also do
steps 2–4 in one go:

```bash
./scripts/deploy-docker4.sh --version 0.15.66 --commit "fix: ..." --push
```

## What the container is

| | |
|---|---|
| Image | `clanker-guard:<version>`, `FROM scratch` (static Go binary + built UI + CA bundle) |
| Container | `clanker-guard`, `--restart unless-stopped`, runs as uid 1000, **not root** |
| Volumes | `~/clanker-guard/data` → `/data` (SQLite: history + fleet), `~/clanker-guard/config` → `/config` (dashboard password) |
| Banner | The container is only the origin: TLS, HSTS and redirects belong to the proxy |
| Docs on host | `~/clanker-guard/README.md` |

## Behind the TLS proxy

The dashboard is internet-facing, so four things matter:

1. **Trust the proxy for client addresses and HTTPS signalling.** Otherwise
   every request arrives from the proxy's address (one shared login-rate-limit
   bucket — ten wrong passwords from anyone would lock you out too), and the
   server cannot trust `X-Forwarded-Proto: https`. Forwarded headers are ignored
   unless the immediate peer is in `--trusted-proxies`; without it the session
   cookie is not marked `Secure`, HSTS is not emitted, and generated agent
   install commands use `http://`. Find the proxy's address:

   ```bash
   ssh docker4.test.intra "docker logs --since 10m clanker-guard | grep 'unauthenticated api request' | tail -1"
   ```

   then redeploy once with it:

   ```bash
   ./scripts/deploy-docker4.sh --version <v> --trusted-proxies 192.168.20.<proxy-ip>
   ```

   Only the configured addresses' `X-Forwarded-For` and `X-Forwarded-Proto`
   headers are believed (`X-Forwarded-For` is walked right to left, so a client
   cannot forge its way past the limiter). Until it is set, the peer address is
   used and spoofed forwarded headers are ignored — safe, but coarse.

2. **Cookies.** The session cookie is marked `Secure` (and HSTS is emitted) only
   when the request is directly TLS or arrives with `X-Forwarded-Proto: https`
   from a configured trusted-proxy peer (NPM sends it). If you see a cookie
   without `Secure` in DevTools, either the proxy is not forwarding that header
   or its address is not in `--trusted-proxies`.

3. **Do not publish plain HTTP beyond loopback by default.**
   `deploy-docker4.sh` now publishes the container port on `127.0.0.1:8787` by
   default so only a local TLS-terminating proxy can reach the plain-HTTP origin.
   If the proxy runs elsewhere, pass `--publish-addr <address>` together with
   `--allow-insecure-public-listen` only after confirming network/firewall
   isolation; the server itself has no TLS listener.

4. **Proxy settings that must stay on:** *Force SSL*, *HTTP/2* (optional), *Block
   common exploits*, and **no caching for `/api/*`** (a cached 401 or stale JSON
   will confuse both the UI and agents). Websockets are not used.

## Sessions and tokens

- **Password sessions are revocable server-side.** Each sign-in creates a
  hashed session record in `/config/auth.json`; logging out or using
  **Sign out everywhere** (or an administrator revoking an account's sessions)
  invalidates the cookie immediately, including replays of a stolen cookie.
  Sessions expire after both the absolute `--session-ttl` and inactivity
  (`DefaultSessionIdleTTL`, 2 hours), and every request refreshes the idle
  timer. Upgrading from a build without server-side session records signs
  existing browser sessions out once, by design; sign in again.
- **Tokens are for automation.** `X-Guard-Token` remains the shared
  administrative credential for scripts and the endpoint agent, and is not
  stored in browser storage by the dashboard. The browser accepts a token only
  in memory for the current tab when no password is configured; prefer
  password sign-in for people and keep the shared token out of browsers.

## Agents over HTTPS

With TLS at the edge there is no reason to run agents over plain HTTP, and the
`--allow-insecure-http` escape hatch should not be used for this deployment:

```bash
clanker-guard-agent enroll --server https://<public-host> \
  --enroll-token <token minted in Settings → Agents>     # single use, 24h TTL
clanker-guard-agent service restart
clanker-guard-agent doctor
```

Tokens are single use; mint one per endpoint.

## Retention, derivations and scan concurrency

- **Retention defaults to 365 days** for raw stored assessments (`--retention-days` /
  `CLANKER_GUARD_RETENTION_DAYS`; pass `-1` to keep everything). Trend snapshots
  and remediation work items survive pruning; the read model is refreshed after
  a prune.
- **Derived state is outboxed.** The report receipt commits a durable
  `report_derivations` row in the same transaction as the run. Remediation,
  Windows diagnostics, trend snapshots and read-model refresh are idempotent and
  retried at startup, periodically, by maintenance sweeps, and on duplicate
  uploads. `/api/meta.derivations` and `/api/health` surface pending/failed
  derivations and the last error; tests never mistake a failed derivation for a
  successful receipt.
- **Local scans are bounded** by `MaxConcurrentScans` (default 4) with a
  semaphore/queue; queued scans can be canceled before they start. Cancellation
  performs the conditional terminal transition first, so a finishing worker
  cannot mark a canceled job done or reconcile its report.

## Sessions and tokens

```bash
# upgrade: run the loop above with a new --version

# rollback: the previous image is still tagged locally
ssh docker4.test.intra 'docker images clanker-guard'
ssh docker4.test.intra 'docker rm -f clanker-guard && docker run -d --name clanker-guard \
  --restart unless-stopped --user 1000:1000 -p 8787:8787 \
  -v /home/dzacharias/clanker-guard/data:/data \
  -v /home/dzacharias/clanker-guard/config:/config \
  clanker-guard:<previous-version> --listen 0.0.0.0:8787 --web-dir /web \
  --cache /data/intel.db --auth-file /config/auth.json'

# backup: two files
sudo systemctl stop docker || true          # or: docker stop clanker-guard
cp ~/clanker-guard/data/intel.db{,.$(date +%F)}
cp ~/clanker-guard/config/auth.json{,.$(date +%F)}
docker start clanker-guard
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Blank page in the browser, health 200 | DevTools → Network: is the JS bundle 200? Was the request redirected to https? Is a proxy/VPN intercepting the name? |
| 502 from the proxy | `ssh docker4.test.intra 'docker ps --filter name=clanker-guard'` and `docker logs --tail 30 clanker-guard` |
| Login works, then every action 401 | cookie not being sent: proxy must forward `X-Forwarded-Proto` and not strip `Set-Cookie` |
| Agent reports "cannot reach" | `clanker-guard-agent doctor`; check the public URL resolves and TLS is valid from that endpoint |
| Rate-limited while nobody is attacking | `--trusted-proxies` is not set, so all clients share the proxy's address |

## Pre-upgrade backup, rollback, and restore drill

`scripts/deploy-docker4.sh` refuses a dirty working tree unless `--allow-dirty`
is passed. Every real deploy then:

1. Tags the image with the version and short commit (`clanker-guard:<version>-<sha>`).
2. Runs `scripts/backup-intel.py` on the host before swapping containers. The
   script uses `VACUUM INTO` inside a private temporary directory, verifies
   `PRAGMA integrity_check`, and creates the final backup with mode `0600` under
   `/home/dzacharias/clanker-guard/backups/`.
3. Records the previous container's immutable image ID before removing it.
4. Runs the health, login, auth and release-base smoke checks. If any check
   fails, the script restores the pre-upgrade database backup (removing stale
   WAL/SHM files) and restarts the previous image with the same arguments.
5. Appends a JSON line to `<remote>/image/deployments.jsonl` recording the
   version, commit, image ID, backup path and timestamp.

Restore drill (also covered by `TestBackupRestoresIntoFreshServer` in
`internal/vuln/api/p2_5_test.go`):

1. Stop the container: `docker rm -f clanker-guard`.
2. Pick the verified backup path from `deployments.jsonl`.
3. Copy it into place as `intel.db` (mode `0600`), removing `intel.db-wal` and
   `intel.db-shm` beside it.
4. Start the previous image with the recorded `docker run` arguments.
5. Verify `/api/health` reports `"status":"ok"` and the Overview shows the
   expected assessments. Startup fails closed if the backup carries a schema
   version newer than the running binary; restore the matching server version
   instead of downgrading the schema.

The database records its schema version in `schema_migrations` and refuses to
start when that version is newer than the binary supports. The restore drill is
documented in `docs/RELEASE.md` and checked by `scripts/workflows.test.sh`.

## Webhook outbound policy

Notification webhooks must use HTTPS, except loopback (for local receivers).
Private RFC1918/ULA destinations are refused by default; opt in deliberately
with `CLANKER_GUARD_ALLOW_PRIVATE_WEBHOOK=1`. Link-local/metadata addresses are
always refused, redirects are not followed, and the validated DNS addresses are
pinned for the request to prevent rebinding.

## Credential file permissions

The settings-table secrets (NVD API key and notification webhook secret) are
encrypted at rest with AES-256-GCM. The key is read from
`CLANKER_GUARD_SECRET_KEY` (base64/hex 32 bytes) or `<config>/secrets.key`
(0600, generated on first use; deployed to `/config/secrets.key`, not `/data`).
Legacy plaintext settings are migrated on startup. Credential files now fail
closed when group/other permissions are present:
`auth.json`, `gitlab.json`, `github.json`, the AI store's `credentials.json`,
`master.key`, and the agent's `agent.json` (on non-Windows platforms where mode
bits are meaningful). Run `chmod 600` and `chown` to the service account before
starting the server or agent. Enrollment tokens remain single-use and are
capped at 24 hours; the dashboard warns that copied install commands contain
the token and shell history may retain it.


## Readiness and background supervision

`GET /api/health` is the liveness probe: it does not fail when storage is
broken, so an orchestrator does not kill-loop a process that can still answer
requests. `GET /api/ready` is the readiness probe: it checks SQLite (`SELECT 1`),
the schema version, cache-directory writability, and failed report derivations,
returning `503` with `ready: false` when any check fails. Error details stay in
the server log; the public response carries only check names and pass/fail
states.

The maintenance, intelligence-sync, derivation-repair, and snapshot warm-up
background tasks are supervised: panics are logged with a stack trace and the
loop continues on its next tick instead of dying silently. Authenticated
`/api/meta` exposes a `background` map with each loop's run count, panic count,
consecutive failures, last success/error time, and next due time. Maintenance
sweeps are single-flight, so overlapping ticks cannot duplicate digest
webhooks, feed refreshes, or pruning.


## Retention and snapshot safety

Retention pruning (`DefaultRetentionDays = 365`) now runs after pending report
derivations and trend-snapshot backfill, so a complete report cannot lose its
history point to an ordering race. `PruneRuns` retains runs with pending/failed
derivations, complete runs whose immutable trend snapshot does not exist yet,
and runs referenced by a verified remediation receipt. When an eligible run is
deleted, dangling `report_id` pointers in agent tasks and remediation items are
cleared in the same transaction; `report_derivations` orphans are removed with
it.


## Audit trail integrity and export

The global audit diary is admin-only for reads (viewers and operators receive
`403` on `/api/audit` and `/api/audit/export`). Each entry records the previous
entry hash and its own SHA-256 over the previous hash plus the entry fields, so
the diary is a tamper-evident chain; SQLite triggers reject direct UPDATE and
DELETE statements on `audit_log`. Existing rows are migrated and chained once at
startup.

`GET /api/audit/export` returns the full chain in sequence order together with
the head hash and an HMAC-SHA256 signature made with the server secret key
(`CLANKER_GUARD_SECRET_KEY` / `/config/secrets.key`). Store the export off-box
if it must survive local database loss; verify the chain with
`Store.VerifyAuditChain` or by recomputing each link. Failed sign-ins, sign-in
rate limits, AI credential/settings changes, agent enrollment/token/revocation
lifecycle, automation config changes, role changes, ticket actions,
maintenance and backups are all recorded without secret values.


## Observability and SIEM export

Operational metrics, request-ID logging, alert thresholds and signed audit export
shipping are documented in [OBSERVABILITY.md](OBSERVABILITY.md). The Prometheus
scrape endpoint is `GET /api/operations/metrics` (administrator session or
`X-Guard-Token`).
