# Clanker CLI

<p>
  <img src="assets/clanker-logo.png" alt="Clanker logo" width="96" height="96">
</p>

Open-source infrastructure CLI for [Clanker DevOps](https://clankercloud.ai/clanker-devops), the cloud-operations workflow within Clanker Cloud.

[Clanker Cloud](https://clankercloud.ai/) is a browser-based AI workspace for people and agents. Its Projects keep files, instructions, Sessions, and saved outputs together. Use the [AI agent workspace guide](https://clankercloud.ai/learn/ai-agent-workspace) for ongoing project work and the [AI agent factory guide](https://clankercloud.ai/learn/ai-agent-factory) to design, configure, test, maintain, and distribute reusable custom Agents.

For hosted Workspace, [start in your browser](https://workspace.clankercloud.ai/) or connect a compatible external assistant through [hosted Workspace MCP](https://clankercloud.ai/for-ai-agents). Ordinary hosted Project work does not require installing this CLI, configuring cloud-provider credentials, or running a local infrastructure scan. This repository documents the separate terminal and local infrastructure workflows.

Docs available at [docs.clankercloud.ai](https://docs.clankercloud.ai/)

Language: English | [简体中文](README.zh-CN.md)

Ask questions about your infra (and optionally GitHub/etc). Clanker can inspect existing environments and also generate or apply infrastructure and deploy plans through its maker and deploy flows.

Repo: [bgdnvk/clanker](https://github.com/bgdnvk/clanker)

Homebrew tap: [clankercloud/homebrew-tap](https://github.com/clankercloud/homebrew-tap)

### Testing

```bash
cd web && npm run test          # jsdom component tests
cd web && npm run test:e2e      # Playwright: real browser, real API, isolated cache
```

The Playwright suite covers every route, the scan workflow, authenticated
downloads, accessibility (axe + keyboard) and five viewports across Chromium,
Firefox and WebKit. See [docs/TESTING.md](docs/TESTING.md) for the harness and the
defect log it produced.

### Continuous improvement

Analyst reviews feed a controlled improvement loop: reviews are verified against
advisory evidence, recurring limitations become proposals backed by test
fixtures, and a proposal is deployed only after a human approves it and its tests
pass. Changes are versioned detection rules with a one-command rollback — the
scanner never rewrites its own code.

```bash
clanker vuln feedback <finding-id> --verdict false_positive --reason vendor_patch_installed
clanker vuln improve list
clanker vuln improve approve IMP-0001 --actor you
clanker vuln improve deploy  IMP-0001 --actor you
```

See [docs/IMPROVEMENT.md](docs/IMPROVEMENT.md).

### Web interface

```bash
./bin/clanker vuln serve --listen 127.0.0.1:8787 --web-dir web/dist
```

A React/TypeScript UI over the same local data: security overview, asset
inventory, vulnerability triage with evidence and confidence, guided scanning
with real progress, reports with JSON/Markdown/SARIF/HTML export, a software asset
inventory export (CSV for an asset register, CycloneDX SBOM for tooling), endpoint agent
installers, and a deterministic "Ask Guard" panel. See
[docs/UI.md](docs/UI.md) for the design system, accessibility notes and the API
contract. Build the assets once with `cd web && npm ci && npm run build`.

#### GitLab ticketing

Findings can be turned into GitLab issues from the finding panel: Settings →
Integrations → GitLab takes a server URL, an access token and a destination project, then
**Create GitLab Ticket** previews the issue body, creates it through the GitLab API and
stores the link and state. Off by default; the token is write-only and never returned to the
browser. See [docs/GITLAB.md](docs/GITLAB.md) for configuration, the security rules (SSRF,
plain-HTTP, redirects, duplicate prevention) and what the generated issue contains.

#### Agent transport and identity

The agent only talks to the dashboard over **HTTPS**. `enroll`, `watch` and every
report refuse a plain-HTTP URL unless it is loopback (tests, a co-located server)
or the operator passed `--allow-insecure-http` for an isolated lab network; the
decision is recorded in the agent config and re-checked on every run.

Enrollment tokens are single use and expire after 24 hours; the dashboard mints one
per endpoint (Settings → Agents → New enrollment token) and the installer consumes
it. Reported results are replay-protected (monotonic sequence + payload digest) and
spooled locally if the dashboard is unreachable.

A hostname is **not** an identity. Once a host is enrolled, a second machine
claiming the same name cannot take the identity over: enrollment answers `409
identity_conflict` unless the request presents the existing agent credential
(which a reinstall does automatically from `~/.config/clanker-guard/agent.json`).
If an endpoint has genuinely lost its credential, the operator revokes it in
Settings → Agents and enrolls again — revocation is immediate and issues a new
agent id.

### Signing in

Binding beyond localhost needs a credential. Create a dashboard password once and
sign in from the browser instead of pasting a token into every tab:

```bash
clanker vuln auth set-password --generate   # prints the password once
clanker vuln auth status                    # user, file, last change
CLANKER_GUARD_TOKEN=... clanker vuln serve --listen 0.0.0.0:8787 --web-dir web/dist
```

The password is bcrypt-hashed in a 0600 file under the user config directory
(`~/.config/clanker-guard/auth.json`, override with `--auth-file` or
`CLANKER_GUARD_AUTH_FILE`), deliberately outside the scan cache so clearing the
cache never locks you out. Signing in sets an HttpOnly, `SameSite=Strict` session
cookie that lasts `--session-ttl` (default 30 days) and survives a server restart.
Changing the password rotates the signing key, so every existing session ends.

The `X-Guard-Token` header keeps working for scripts, exports and the endpoint
agent, and a deployment with only `CLANKER_GUARD_TOKEN` still shows the token form
on `/login`. State-changing cookie requests must come from the dashboard itself
(`Origin`/`Sec-Fetch-Site`), and password guessing is rate limited per source
address (10 failures / 15 minutes).

Over plain HTTP on a trusted LAN the cookie is `HttpOnly` + `SameSite=Strict` but
not `Secure` (there is no TLS to demand). Serve the dashboard behind TLS — or
through a proxy that sets `X-Forwarded-Proto: https` — and the `Secure` flag is
added automatically.

## Vulnerability assessment (Clanker Guard)

`clanker vuln` is a separate, evidence-based vulnerability assessment subsystem:
endpoint software inventory, OSV/KEV/EPSS correlation with ecosystem-aware
version semantics, vendor-backport handling, and JSON/Markdown/SARIF/HTML
reports. It does not replace `clanker scan` (cost) or `clanker security`
(posture), and it never scans a network without an authorisation scope file.

```bash
clanker vuln scan --local
clanker vuln feeds update --with-osv
clanker vuln ask "what should I patch first?"
```

A standalone endpoint agent (`clanker-guard-agent`) runs the same assessment with
no cloud dependency and no privileges; enrolling it in a dashboard installs a
background service so the endpoint stays reachable. Release builds and the verified
installers are published at
[github.com/derekzacharias/clanker-guard-agent](https://github.com/derekzacharias/clanker-guard-agent/releases):

```bash
# Linux / macOS — requires curl, openssl and sha256sum (or shasum on macOS);
# verifies the published SHA-256 and signature, enrolls, scans and reports back
# (paste the command from Settings → Agents: it carries --server and the
# enrollment token for your dashboard)
curl -fsSL https://github.com/derekzacharias/clanker-guard-agent/releases/download/v0.4.30/install-agent.sh \
  | bash -s -- --version 0.4.30 --server http://<dashboard>:8787 --enroll-token <token> --watch

# Windows (PowerShell)
iwr https://github.com/derekzacharias/clanker-guard-agent/releases/download/v0.4.30/install-agent.ps1 `
  -OutFile "$env:TEMP\install-agent.ps1" -UseBasicParsing
& "$env:TEMP\install-agent.ps1" -Version 0.4.30 -Server "http://<dashboard>:8787" -EnrollToken "<token>"
```

An installed endpoint enrolls once (exchanging the enrollment token for its own
credential), runs one assessment, and uploads the findings plus its progress. The
dashboard then shows the endpoint under Settings → Agents with what it is doing,
how many findings it reported, and a revoke action. Nothing is sent anywhere
else, and the server cannot send it commands beyond "run a scan now".

The installer adds a background service (systemd unit — user unit for a normal
account, system unit when run as root — LaunchAgent or a logon task) so nothing
has to be scheduled by hand; `--no-service` skips that, and
`clanker-guard-agent uninstall --yes` stops and removes the service too. Upgrading
an already-enrolled endpoint does not require a reboot: rerun the installer (with
or without `--server`), or on 0.4.30+ run `clanker-guard-agent update`, and the
background service or running watcher is replaced and restarted on the new binary
immediately; the new version announces itself on startup and the dashboard updates
without waiting for a scan. Hosts still on 0.4.29 or older need the installer once
to pick up this handover behavior. `--watch` (or running `clanker-guard-agent watch` later) leaves the
endpoint available for dashboard-requested scans (New scan → **Endpoint Scan**): the
agent holds a request open, so a scan starts the moment it is requested and the
dashboard can tell online (reachable) from offline (unreachable) — while the server
still never connects to the endpoint. A request for an endpoint with no watcher is
queued and can be withdrawn from the dashboard.
Point the dashboard at the same host to show these commands in Settings → Agents:

```bash
# the dashboard advertises cmd.Version as the agent version, so stamp it to match
# the published tag when building (a default build reports "dev")
go build -ldflags "-X github.com/bgdnvk/clanker/cmd.Version=0.15.66" -o bin/clanker .

CLANKER_GUARD_RELEASE_BASE=https://github.com/derekzacharias/clanker-guard-agent/releases/download/v0.4.30 \
  clanker vuln serve --listen 127.0.0.1:8787 --web-dir web/dist
```

See [docs/VULN.md](docs/VULN.md) for architecture, accuracy rules, coverage limits,
the confidence model and the roadmap. Planned work lives in
[docs/BACKLOG.md](docs/BACKLOG.md); deployment in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Install

### Homebrew (can be outdated, the best is to build from master)

```bash
brew tap clankercloud/tap
brew install clanker
```

### From source

```bash
make install
```

### Self-update

```bash
clanker update
```

By default, `clanker update` replaces the current binary with the latest GitHub
release from `bgdnvk/clanker`. To track the latest commit on the repository's
default branch instead, set the update channel during setup:

```bash
clanker config init --update-channel main
```

or edit `~/.clanker.yaml`:

```yaml
update:
    channel: main # release or main
```

You can also override it for one run:

```bash
clanker update --channel release
clanker update --channel main
```

### Requirements

- Go
- Provider CLIs only for the providers you want Clanker to inspect or manage

```bash
clanker onboarding scan
clanker onboarding scan --provider aws,gcp,azure,kubernetes,flyio,linear,notion --format json
clanker onboarding install --dry-run --provider aws,gcp,azure,kubernetes,flyio
clanker onboarding install --yes aws gcloud az kubectl flyctl
```

`clanker onboarding scan` detects local credentials and missing provider CLIs,
then returns official install docs, auth commands, and token/account URLs for
users and agents. Install only the tools needed for selected or detected
providers. Examples: AWS uses the official AWS CLI installer and local profiles,
GCP uses the official Google Cloud CLI plus Application Default Credentials, and
Azure uses the official Azure CLI sign-in flow. Agents asked to install or use
the Clanker infrastructure CLI should run the install step, rerun the scan,
then walk any remaining browser login, SSO, sudo, or official API-token step
with the user. For hosted Workspace Projects, files, or custom Agents, follow
[hosted Workspace onboarding](https://clankercloud.ai/for-ai-agents) instead;
that connection uses browser authorization and the permissions the user grants.

## Config

Copy the example config and edit it for your environments/providers:

```bash
cp .clanker.example.yaml ~/.clanker.yaml
```

alternatively you can do
`clanker config init`

Most providers use env vars for keys (see [.clanker.example.yaml](.clanker.example.yaml)), e.g.:

```bash
export OPENAI_API_KEY="..."
export GEMINI_API_KEY="..."
export COHERE_API_KEY="..."
```

### No config file defaults

If you run without `~/.clanker.yaml`:

- Default provider: `openai` (unless you pass `--ai-profile`).
- OpenAI key order: `--openai-key` → `OPENAI_API_KEY` (also supports `ai.providers.openai.api_key` and `ai.providers.openai.api_key_env` if config exists).
- Gemini API key order (when using `--ai-profile gemini-api`): `--gemini-key` → `GEMINI_API_KEY` (also supports `ai.providers.gemini-api.api_key` and `ai.providers.gemini-api.api_key_env` if config exists).
- Cohere API key order (when using `--ai-profile cohere`): `--cohere-key` → `COHERE_API_KEY` (also supports `ai.providers.cohere.api_key` and `ai.providers.cohere.api_key_env` if config exists).
- Model: `openai` defaults to `gpt-5`; `gemini`/`gemini-api` defaults to `gemini-2.5-flash`; `cohere` defaults to `command-a-03-2025`.

### AWS

Clanker uses your local AWS CLI profiles (not raw access keys in the clanker config).

Create a profile with the official AWS CLI. Prefer SSO where your AWS account
supports it; use access keys only when your account requires them.

```bash
aws configure sso
aws sso login --profile clankercloud-tekbog
aws configure --profile clankercloud-tekbog | cat
aws sts get-caller-identity --profile clankercloud-tekbog | cat
```

Set the default environment + profile in `~/.clanker.yaml`:

```yaml
infra:
    default_provider: aws
    default_environment: clankercloud

    aws:
        environments:
            clankercloud:
                profile: clankercloud-tekbog
                region: us-east-1
```

Override for a single command:

```bash
clanker ask --aws --profile clankercloud-tekbog "what lambdas do we have?" | cat
```

### Cloud Provider Inventory Examples

Use static `list` commands for read-only inventory without AI interpretation:

```bash
clanker aws list resources
clanker aws list all-services
clanker aws list bedrock-kb
clanker gcp list services
clanker gcp list resources
clanker gcp list run-worker-pools
clanker azure list resource-graph
clanker azure list private-endpoints
clanker azure list ai-search
clanker cf list ai-search
clanker cf list browser-sessions
clanker cf list secrets-stores
clanker cf list pipelines
```

Each provider exposes the full supported resource list through its help:

```bash
clanker aws list --help
clanker gcp list --help
clanker azure list --help
clanker cf list --help
```

## Usage

### Clanker Apps

Clanker Apps are account-scoped, immutable deployments for small team software.
Deploy a complete HTML document when you need working JavaScript, forms,
browser storage, external resources, downloads, navigation, or API calls. The
document runs as supplied at its own public app URL; network calls follow normal
browser and API CORS behavior.

Creating an app or deployment keeps it private. `activate` (also available as
`publish` or `share`) publishes one deployment and returns its shareable link.
The full JSON result stays available while a concise `Public URL:` line makes
the link easy to copy. `unpublish` removes public access without removing
retained versions. `delete` permanently disposes of the app, all versions, and
hosted artifacts.

For example, save a complete app as `index.html`, then deploy it:

```html
<!doctype html>
<title>Team CRM</title>
<main id="app"></main>
<script>
  const contacts = [{ name: "Ada", company: "Analytical Engines" }];
  document.querySelector("#app").textContent =
    `${contacts.length} contact: ${contacts[0].name}`;
</script>
```

```bash
export CLANKER_CLOUD_API_KEY="..."

clanker cloud apps create "Team CRM" --description "Shared contact workspace"
clanker cloud apps deploy APP_ID --html-file ./index.html
clanker cloud apps deployments APP_ID
clanker cloud apps share APP_ID DEPLOYMENT_ID
clanker cloud apps unpublish APP_ID
clanker cloud apps delete APP_ID
```

Single-file HTML deployments are valid UTF-8 and limited to 2 MiB. The CLI
sends exactly the supplied HTML; it does not remove features or filter content.
Deployment output identifies this runtime as `clanker-html-v1` and reports its
file count, total bytes, and browser network policy.

HTML apps can explicitly opt into hosted Gemini and/or Kimi calls without
shipping provider credentials in the document:

```bash
clanker cloud apps deploy APP_ID \
  --html-file ./agent.html \
  --agentic-provider gemini \
  --agentic-provider kimi
```

Inside the deployed HTML, derive the root-stable app endpoint before calling it
so the request still works after client-side navigation:

```js
const slug = location.pathname.split("/")[2];
const endpoint = `/a/${encodeURIComponent(slug)}/__clanker/llm`;
const response = await fetch(endpoint, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    provider: "gemini",
    messages: [{ role: "user", content: "Summarize these contacts" }],
  }),
});
const result = await response.json();
```

Agentic access is absent unless at least one `--agentic-provider` is supplied.
When enabled, the defaults are also the launch ceilings: 25 requests per app
per UTC day, 16000 input characters per request, and 1024 output tokens per
request.
Lower them with `--agentic-daily-requests`, `--agentic-max-input-chars`, and
`--agentic-max-output-tokens`. The limits must remain at least 1. Agentic
options apply only to HTML deployments. These controls are versioned with the
deployment, while the daily request counter is app-wide and continues across
deployment activations until the next UTC day.

The existing fixed-renderer `appSpec` v1 runtime remains available for
declarative snapshots. Save a specification such as this as `app-spec.json`:

```json
{
  "schemaVersion": 1,
  "title": "Team CRM",
  "description": "Shared contact workspace",
  "theme": "ocean",
  "blocks": [
    {
      "type": "metrics",
      "title": "Overview",
      "items": [{ "label": "Contacts", "value": "12" }]
    },
    {
      "type": "table",
      "title": "Contacts",
      "columns": ["Name", "Company"],
      "rows": [["Ada", "Analytical Engines"]]
    }
  ]
}
```

```bash
clanker cloud apps deploy APP_ID --app-spec-file ./app-spec.json
```

The v1 block types are `metrics`, `text`, `table`, `cards`, and `list`.
Specifications are limited to 24 blocks and 256 KiB. Use exactly one of
`--html`, `--html-file`, `--app-spec-json`, or `--app-spec-file` for each
deployment.

Create and deploy generate a valid idempotency key automatically. Pass
`--idempotency-key` when you need the same stable key across manual retries.

One-shot sandbox tasks require an account key, then dispose their compute and
persistent sandbox storage before returning. If cleanup fails, the command
prints the sandbox id and an exact `sandboxes delete` retry command. Use
`--keep-sandbox` only for intentional debugging work:

```bash
clanker cloud sandboxes run "inspect this repository and summarize it"
clanker cloud sandboxes run --keep-sandbox "prepare a debugging workspace"
```

### MCP

Clanker also exposes its own MCP surface as a CLI command.

Run it over HTTP:

```bash
clanker mcp --transport http --listen 127.0.0.1:39393 | cat
```

Or over stdio for MCP clients that launch commands directly:

```bash
clanker mcp --transport stdio | cat
```

The CLI MCP currently exposes tools to:

- return the installed Clanker version
- return Clanker routing decisions for a prompt
- run local `clanker` commands through MCP, including `ask`, `openclaw`, and other subcommands
- launch and talk to the Clanker Cloud desktop app through its local backend
- inspect and chat with Kubernetes clusters through native `clanker_k8s_*` MCP tools, including `clanker_k8s_ask_cluster`

Clanker chat routing also recognizes Clanker Cloud app questions now. If you use `clanker talk` and ask about the running desktop app or its saved settings, it will try the local Clanker Cloud backend first and fall back to Hermes if the app is not running.

Examples:

```bash
clanker ask --route-only "use clanker cloud mcp to show my saved settings" | cat
clanker ask --route-only "ask clanker cloud about the running app backend" | cat
clanker mcp --transport http --listen 127.0.0.1:39393 | cat
```

Example MCP calls against the standalone Clanker CLI server:

```bash
# Start the HTTP MCP server
clanker mcp --transport http --listen 127.0.0.1:39393 | cat

# Initialize a client session
curl -sS -X POST http://127.0.0.1:39393/mcp \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"local-cli","version":"1.0"}}}' | jq

# List available CLI MCP tools
curl -sS -X POST http://127.0.0.1:39393/mcp \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | jq

# Return the installed clanker version
curl -sS -X POST http://127.0.0.1:39393/mcp \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"clanker_version","arguments":{}}}' | jq

# Return the internal route decision for a prompt
curl -sS -X POST http://127.0.0.1:39393/mcp \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"clanker_route_question","arguments":{"question":"use clanker cloud mcp to show my saved settings"}}}' | jq

# Run a real clanker command through MCP
curl -sS -X POST http://127.0.0.1:39393/mcp \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"clanker_run_command","arguments":{"args":["ask","--route-only","use clanker cloud mcp to show my saved settings"]}}}' | jq
```

The standalone CLI MCP currently exposes these tools:

- `clanker_version`
- `clanker_route_question`
- `clanker_run_command`
- `clanker_cloud_app_status`
- `clanker_cloud_launch_app`
- `clanker_cloud_ask_app`
- `clanker_cloud_call_backend_api`
- `clanker_k8s_list_clusters`
- `clanker_k8s_get_resources`
- `clanker_k8s_ask_cluster`
- `clanker_k8s_logs`
- `clanker_k8s_exec`
- `clanker_k8s_scale`
- `clanker_k8s_restart`
- `clanker_k8s_rollout`
- `clanker_k8s_apply`
- `clanker_k8s_delete_resource`
- `clanker_k8s_helm_install`
- `clanker_k8s_helm_upgrade`
- `clanker_k8s_helm_list`
- `clanker_k8s_helm_uninstall`
- `clanker_k8s_node_cordon`
- `clanker_k8s_node_uncordon`
- `clanker_k8s_node_drain`

Flags:

- `--aws`: force AWS context/tooling for the question (uses the default env/profile from `~/.clanker.yaml` unless you pass `--profile`)
- `--tencent`: force Tencent Cloud context/tooling for the question (uses `tencent.*` config or `TENCENTCLOUD_*` env vars)
- `--profile <name>`: override the AWS CLI profile for this run
- `--ai-profile <name>`: select an AI provider profile from `ai.providers.<name>` (overrides `ai.default_provider`)
- `--maker`: generate a provider execution plan (JSON) for infrastructure changes
- `--destroyer`: allow destructive cloud operations when using `--maker`
- `--apply`: apply an approved maker plan (reads from stdin unless `--plan-file` is provided)
- `--plan-file <path>`: optional path to maker plan JSON file for `--apply`
- `--debug`: print diagnostics (selected tools, AWS CLI calls, prompt sizes)
- `--agent-trace`: print detailed coordinator/agent lifecycle logs (tool selection + investigation steps)

```bash
clanker ask "what's the status of my chat service lambda?"

clanker ask --profile dev "what's the last error from my big-api-service lambda?"

clanker ask --ai-profile openai "What are the latest logs for our dev Lambda functions?"

clanker ask --ai-profile cohere --cohere-model command-a-03-2025 "Summarize the current deployment risks in dev."

clanker ask --agent-trace --profile dev "how can i create an additional lambda and link it to dev?"

# Maker (plan + apply)

# Generate a plan (prints JSON)
clanker ask --aws --maker "create a small ec2 instance and a postgres rds" | cat

# Apply an approved plan from stdin
clanker ask --aws --maker --apply < plan.json | cat

# Apply an approved plan from a file
clanker ask --aws --maker --apply --plan-file plan.json | cat

# Allow destructive operations (only with explicit intent)
clanker ask --aws --maker --destroyer "delete the clanka-postgres rds instance" | cat

# Tencent Cloud maker uses direct Tencent API calls
clanker ask --tencent --maker "create a VPC named clanker-demo in ap-singapore" | cat
```

### Security

Minimal security scan commands:

```bash
# Best-effort scan using whatever local provider access is already configured
clanker security | cat

# Focus the scan on a specific service or attack surface
clanker security "review public APIs, IAM blast radius, and auth gaps around clanker-auth" | cat

# Pin provider-side helpers to a specific account, project, or workspace
clanker security --profile prod --gcp-project my-gcp-project --workspace prod | cat

# Re-check auth-gated routes with runtime auth attached to the probe set
export CLANKER_RUNTIME_SECURITY_BEARER_TOKEN="your-token"
clanker security "verify which routes unlock with auth" | cat
```

Notes:

- Without `CLANKER_RUNTIME_DEEP_RESEARCH_ESTATE_JSON`, the scan still runs in best-effort mode using live provider context only.
- DigitalOcean live coverage works with either `digitalocean.api_token` / `DO_API_TOKEN` / `DIGITALOCEAN_ACCESS_TOKEN` or an authenticated `doctl` session.
- Supabase live coverage needs a configured `databases.connections` entry with `vendor: supabase`, or a runtime `CLANKER_RUNTIME_DB_CONNECTION_JSON` connection.
- Verda live coverage needs `verda.client_id` / `verda.client_secret`, `VERDA_CLIENT_ID` / `VERDA_CLIENT_SECRET`, or `verda auth login`.

### SRE Bot

Clanker can run a lightweight SRE bot that adapts to the infrastructure it finds and reports heartbeat/discovery events into Clanker Cloud Cerebro. Docker is the default runtime, but local foreground, launchd, systemd, Kubernetes, and minimal cloud VM install assets are available on request.

```bash
# Inspect what the SRE bot can see before installing anything
clanker sre discover | cat
clanker sre discover --format json | cat

# Plan the default Docker install
clanker sre plan --sre | cat

# Build a local Docker image from this repository if you are not using a published image
docker build -f Dockerfile.sre -t clanker-sre:local . | cat
clanker sre plan --sre --image clanker-sre:local | cat

# Generate Docker install assets under ~/.clanker/sre/install
export CLANKER_CEREBRO_URL="http://127.0.0.1:8080/api"
export CLANKER_CEREBRO_INGEST_TOKEN="..."
clanker sre install --sre --target docker --image clanker-sre:local --apply | cat

# Run locally in the foreground instead of Docker
clanker sre run --sre --target local --interval 60s | cat

# Request other install recipes explicitly
clanker sre install --sre --target launchd --apply | cat
clanker sre install --sre --target systemd --apply | cat
clanker sre install --sre --target k8s --apply | cat
clanker sre install --sre --target cloud-vm --apply | cat
```

The SRE bot does not assume Kubernetes, Helm, or OpenTelemetry. It detects Docker, kubeconfig, provider CLIs/tokens, database config, CI/CD signals, Terraform, and OTel collectors/env vars, then only enables the matching checks. If Cerebro is running locally, `clanker sre run` can auto-detect the desktop backend on ports `8080` to `8084`; remote ingestion requires `CLANKER_CEREBRO_INGEST_TOKEN` on the backend and the same token in the bot environment.

### Maker apply behavior

When you run with `--maker --apply`, the runner tries to be safe and repeatable:

- Idempotent "already exists" errors are treated as success when safe (e.g. duplicate SG rules).
- Some AWS async operations are waited to terminal state (e.g. CloudFormation create/update) so failures surface and can be remediated.
- If the runner detects common AWS runtime issues (CIDR/subnet/template mismatches), it may rewrite and retry the original AWS CLI command.
- If built-in retries/glue are exhausted, it can escalate to AI for prerequisite commands, then retry the original command with exponential backoff.

## Kubernetes Commands

Clanker provides comprehensive Kubernetes cluster management and monitoring capabilities.

### Cluster Management

```bash
# Create an EKS cluster
clanker k8s create eks my-cluster --nodes 2 --node-type t3.small
clanker k8s create eks my-cluster --plan  # Show plan only

# Create a kubeadm cluster on EC2
clanker k8s create kubeadm my-cluster --workers 2 --key-pair my-key
clanker k8s create kubeadm my-cluster --plan  # Show plan only

# List clusters
clanker k8s list eks
clanker k8s list kubeadm

# Delete a cluster
clanker k8s delete eks my-cluster
clanker k8s delete kubeadm my-cluster

# Get kubeconfig for a cluster
clanker k8s kubeconfig eks my-cluster
clanker k8s kubeconfig kubeadm my-cluster
```

### Deploy Applications

```bash
# Deploy a container image
clanker k8s deploy nginx --name my-nginx --port 80
clanker k8s deploy nginx --replicas 3 --namespace production
clanker k8s deploy nginx --plan  # Show plan only
```

### Get Cluster Resources

```bash
# Get all resources from a specific cluster (JSON output)
clanker k8s resources --cluster my-cluster

# Get resources in YAML format
clanker k8s resources --cluster my-cluster -o yaml

# Get resources from all EKS clusters
clanker k8s resources
```

### Pod Logs

```bash
# Get logs from a pod
clanker k8s logs my-pod

# Get logs from a specific container
clanker k8s logs my-pod -c my-container

# Follow logs in real-time
clanker k8s logs my-pod -f

# Get last N lines
clanker k8s logs my-pod --tail 100

# Get logs from a specific time period
clanker k8s logs my-pod --since 1h

# Get logs with timestamps
clanker k8s logs my-pod --timestamps

# Get logs from all containers in a pod
clanker k8s logs my-pod --all-containers

# Get previous container logs (after restart)
clanker k8s logs my-pod -p

# Combine options
clanker k8s logs my-pod -n kube-system --tail 50 --since 30m
```

### Resource Metrics and Statistics

```bash
# Get node metrics
clanker k8s stats nodes
clanker k8s stats nodes --sort-by cpu
clanker k8s stats nodes --sort-by memory
clanker k8s stats nodes -o json
clanker k8s stats nodes -o yaml

# Get pod metrics
clanker k8s stats pods
clanker k8s stats pods -n kube-system
clanker k8s stats pods -A  # All namespaces
clanker k8s stats pods --sort-by memory
clanker k8s stats pods -o json

# Get metrics for a specific pod
clanker k8s stats pod my-pod
clanker k8s stats pod my-pod -n production
clanker k8s stats pod my-pod --containers  # Show container-level metrics
clanker k8s stats pod my-pod -o json

# Get cluster-wide aggregated metrics
clanker k8s stats cluster
clanker k8s stats cluster -o json
```

### K8s Ask: Natural Language Queries

The `k8s ask` command enables natural language queries against your Kubernetes cluster using AI. It uses a three-stage LLM pipeline similar to the AWS ask mode:

1. **Stage 1**: LLM analyzes your question and determines which kubectl operations are needed
2. **Stage 2**: Execute the kubectl operations in parallel
3. **Stage 3**: Combine results with cluster context and generate a markdown response

Conversation history is maintained per cluster for follow-up questions.

```bash
# Basic queries
clanker k8s ask "how many pods are running"
clanker k8s ask "how many nodes do I have"
clanker k8s ask "list all deployments and their replica counts"
clanker k8s ask "tell me the health of my cluster"

# With cluster and profile specification (for EKS)
clanker k8s ask --cluster my-cluster --profile myaws "show me all pods"
clanker k8s ask --cluster prod --profile prod-aws "how many replicas do I have"

# Namespace-specific queries
clanker k8s ask -n kube-system "show me all pods"

# Resource metrics
clanker k8s ask "which pods are using the most memory"
clanker k8s ask "show node resource usage"
clanker k8s ask "top 10 pods by cpu usage"

# Logs and troubleshooting
clanker k8s ask "show me recent logs from nginx"
clanker k8s ask "why is my pod crashing"
clanker k8s ask "show me pods that are not running"
clanker k8s ask "get warning events from the cluster"

# Follow-up questions (uses conversation context)
clanker k8s ask "show me the nginx deployment"
clanker k8s ask "now show me its logs"

# Debug mode (shows LLM operations)
clanker k8s ask --debug "how many pods are running"
```

MCP agents can use the same pipeline through `clanker_k8s_ask_cluster` after starting `clanker mcp`. The tool accepts `question`, optional `cluster`, `context`, `namespace`, `kubeconfig`, `profile`, `provider`, `gcpProject`, `gcpRegion`, `aiProfile`, and `model` fields so agents can ask any reachable EKS, GKE, or kubeconfig-backed cluster without shelling through a generic command tool.

```json
{
  "name": "clanker_k8s_ask_cluster",
  "arguments": {
    "question": "which pods are unhealthy and what should I check next?",
    "cluster": "prod-gke",
    "provider": "gke",
    "gcpProject": "prod-project",
    "gcpRegion": "us-central1",
    "namespace": "payments",
    "model": "gpt-5.1"
  }
}
```

#### K8s Ask Flags

| Flag              | Description                                         |
| ----------------- | --------------------------------------------------- |
| `--cluster`       | EKS cluster name (updates kubeconfig automatically) |
| `--profile`       | AWS profile for EKS clusters                        |
| `--kubeconfig`    | Path to kubeconfig file (default: ~/.kube/config)   |
| `--context`       | kubectl context to use (overrides --cluster)        |
| `-n, --namespace` | Default namespace for queries                       |
| `--ai-profile`    | AI profile to use for LLM queries                   |
| `--model`         | AI model for the selected AI profile                |
| `--debug`         | Show detailed debug output including LLM operations |

### Legacy Natural Language Queries (via `clanker ask`)

The main `ask` command also supports Kubernetes queries through automatic context detection:

```bash
# These queries are automatically routed to K8s handling
clanker ask "show cpu usage for all nodes"
clanker ask "list all pods in kube-system namespace"
clanker ask "why is pod nginx failing"
```

## Digital Ocean

Clanker supports Digital Ocean infrastructure queries via the `doctl` CLI.

### Setup

Install the doctl CLI:

```bash
# macOS
brew install doctl

# Linux (snap)
sudo snap install doctl
```

Set your API token:

```bash
export DO_API_TOKEN="your-token-here"
# or
export DIGITALOCEAN_ACCESS_TOKEN="your-token-here"
```

Or configure in `~/.clanker.yaml`:

```yaml
digitalocean:
    api_token: "your-token-here"
```

### Static Commands

```bash
# List resources directly (no AI)
clanker do list account
clanker do list droplets
clanker do list droplet-autoscale
clanker do list kubernetes
clanker do list databases
clanker do list apps
clanker do list functions
clanker do list serverless-inference-models
clanker do list dedicated-inference
clanker do list gradient-agents --region tor1
clanker do list load-balancers
clanker do list cdns
clanker do list volumes
clanker do list nfs --region nyc3
clanker do list vpcs
clanker do list vpc-peerings
clanker do list vpc-nat-gateways
clanker do list domains
clanker do list firewalls
clanker do list reserved-ips
clanker do list certificates
clanker do list monitoring-alerts
clanker do list registries
clanker do list spaces

# See the full current doctl-backed coverage list
clanker do list --help
```

### AI Queries

```bash
# Ask questions about your Digital Ocean infrastructure
clanker ask --digitalocean "what droplets are running?"
clanker ask --digitalocean "show me my kubernetes clusters"
clanker ask --digitalocean "list all managed databases"
```

### Maker (Plan + Apply)

```bash
# Generate a plan
clanker ask --digitalocean --maker "create a small droplet in nyc1" | cat

# Apply an approved plan
clanker ask --apply --plan-file plan.json | cat

# Allow destructive operations
clanker ask --digitalocean --maker --destroyer "delete the test droplet" | cat
```

## Hetzner Cloud

Clanker supports Hetzner Cloud infrastructure queries via the `hcloud` CLI.

### Setup

Install the hcloud CLI:

```bash
# macOS
brew install hcloud

# Linux
# Download from https://github.com/hetznercloud/cli/releases
```

Set your API token:

```bash
export HCLOUD_TOKEN="your-token-here"
```

Or configure in `~/.clanker.yaml`:

```yaml
hetzner:
    api_token: "your-token-here"
```

### Static Commands

```bash
# List resources directly (no AI)
clanker hetzner list servers
clanker hetzner list load-balancers
clanker hetzner list volumes
clanker hetzner list networks
clanker hetzner list firewalls
clanker hetzner list floating-ips
clanker hetzner list primary-ips
clanker hetzner list ssh-keys
clanker hetzner list images
clanker hetzner list isos
clanker hetzner list certificates
clanker hetzner list placement-groups
clanker hetzner list server-types
clanker hetzner list locations
clanker hetzner list datacenters

# See the full hcloud-backed coverage list
clanker hetzner list --help
```

### AI Queries

```bash
# Ask questions about your Hetzner Cloud infrastructure
clanker ask --hetzner "what servers are running?"
clanker ask --hetzner "show me my load balancers"
clanker ask --hetzner "list all volumes"
```

### Maker (Plan + Apply)

```bash
# Generate a plan
clanker ask --hetzner --maker "create a cx22 server in fsn1" | cat

# Apply an approved plan
clanker ask --apply --plan-file plan.json | cat

# Allow destructive operations
clanker ask --hetzner --maker --destroyer "delete the test server" | cat
```

## Tencent Cloud

Clanker supports Tencent Cloud through direct SDK/API calls. You do not need to install a separate Tencent CLI. The `clanker tencent` command tree is useful for raw inventory, security scans, billing checks, renewal alerts, and TKE kubeconfig export; `clanker ask --tencent` adds natural-language answers on top of that inventory.

### Setup

Create a Tencent Cloud CAM secret ID / secret key with the permissions needed for the services you want to inspect.

Set credentials with environment variables:

```bash
export TENCENTCLOUD_SECRET_ID="AKID..."
export TENCENTCLOUD_SECRET_KEY="..."
export TENCENTCLOUD_REGION="ap-singapore"
```

Or configure in `~/.clanker.yaml`:

```yaml
tencent:
    secret_id: "AKID..."
    secret_key: "..."
    region: ap-singapore
```

Legacy env var aliases are also supported: `TENCENT_SECRET_ID`, `TENCENT_SECRET_KEY`, and `TENCENT_REGION`. If no region is set, Clanker defaults to `ap-singapore`. Static commands also accept `--region`.

### Static Commands

```bash
# List resources directly (no AI)
clanker tencent list cvm
clanker tencent list vpc --region ap-singapore
clanker tencent list security-groups --all-regions
clanker tencent list tke --format json
clanker tencent regions

# Aliases
clanker tc list cvm
clanker tencentcloud list cos
```

Common `list` resources include `cvm`, `vpc`, `subnets`, `security-groups`, `mysql`, `postgres`, `cos`, `tke`, `clb`, `eip`, `cbs`, `ssl`, `cam`, `redis`, `mongodb`, `cynosdb`, `cdn`, `edgeone`, `waf`, `antiddos`, `nat`, `vpn`, `ccn`, `dc`, `monitor`, `cls`, and `cloudaudit`.

### AI Queries

```bash
clanker ask --tencent "what CVMs are running?"
clanker ask --tencent "which security groups expose SSH to the internet?"
clanker ask --tencent "show me TKE clusters and their node counts"
```

### Security, Cost, and TKE Helpers

```bash
# Security group audit
clanker tencent sg-rules sg-abc12345 --region ap-singapore

# JSON security scans
clanker tencent security public-exposure --region ap-singapore
clanker tencent security db-exposure --region ap-singapore
clanker tencent security all --region ap-singapore

# Billing and vouchers
clanker tencent cost by-product --month 2026-05
clanker tencent cost top --month 2026-05 --limit 20
clanker tencent cost vouchers --status unUsed

# Renewal alerts for prepaid resources
clanker tencent expiry --regions=ap-singapore,ap-jakarta --threshold=14 --format=json

# TKE kubeconfig export
clanker tencent kubeconfig cls-abc123 --region ap-singapore > ~/.kube/tencent
```

### Maker (Plan + Apply)

Tencent maker plans use a `tencent-api` verb internally, so execution goes through signed Tencent API requests directly. Destructive API actions require `--destroyer`.

```bash
# Generate a plan
clanker ask --tencent --maker "create a security group that allows HTTPS" | tee plan.json

# Apply an approved plan
clanker ask --apply --plan-file plan.json | cat

# Allow destructive operations
clanker ask --tencent --maker --destroyer "delete the unused test CVM" | cat
```

## Fly.io

Clanker supports Fly.io apps, machines, volumes, secrets, and addons via the Machines REST API plus the legacy GraphQL endpoint for orgs, Postgres, Wireguard, tokens, and marketplace extensions. The `flyctl` (a.k.a. `fly`) CLI is required only for `deploy`, `ssh`, `proxy`, and `secrets set` (which pipes values over stdin so they never appear on the command line).

### Setup

Install the flyctl CLI:

```bash
# macOS
brew install flyctl

# Linux / WSL
curl -L https://fly.io/install.sh | sh

# Windows
iwr https://fly.io/install.ps1 -useb | iex
```

Set your API token (generate one with `flyctl auth token` or at fly.io/dashboard/personal/tokens):

```bash
export FLY_API_TOKEN="your-token-here"
```

Or configure in `~/.clanker.yaml`:

```yaml
flyio:
    api_token: "your-token-here"
    org_slug: "personal" # optional — filter to one org
```

### Static Commands

```bash
# Apps + machines + volumes
clanker fly list apps
clanker fly list machines --app my-app
clanker fly list volumes --app my-app
clanker fly get app my-app
clanker fly get machine 1234abcd --app my-app

# Lifecycle
clanker fly restart machine 1234abcd --app my-app
clanker fly stop 1234abcd --app my-app
clanker fly start 1234abcd --app my-app
clanker fly destroy machine 1234abcd --app my-app --force

# Secrets (names + digests only; values never echoed)
clanker fly list secrets --app my-app
clanker fly secrets set DATABASE_URL=... --app my-app
clanker fly secrets unset OLD_KEY --app my-app

# Networking
clanker fly list ips --app my-app
clanker fly ips allocate --app my-app --type v4
clanker fly list certs --app my-app
clanker fly certs add example.com --app my-app

# Addons
clanker fly list postgres
clanker fly list redis
clanker fly list tigris
clanker fly list extensions

# Platform
clanker fly list regions
clanker fly list orgs
clanker fly auth whoami
```

### AI Queries

```bash
# Ask questions about your Fly.io infrastructure
clanker ask --flyio "what apps are running and in which regions?"
clanker ask --flyio "which machines are using the most memory?"
clanker ask --flyio "do I have any unattached volumes?"
```

Conversation history is preserved per-org at `~/.clanker/conversations/flyio_<org>.json` so follow-ups stay in context.

### Deploy + Scale (via flyctl)

```bash
# Deploy from the working directory
clanker fly deploy --app my-app --region iad

# Adjust scale
clanker fly scale count 3 --app my-app
clanker fly scale vm performance-2x --app my-app

# Roll back a release
clanker fly rollback --app my-app
```

## Verda Cloud

Clanker supports [Verda Cloud](https://verda.com) (ex-DataCrunch), a European GPU/AI cloud. Every operation runs against Verda's REST API directly — the `verda` CLI binary is optional and only needed for `verda auth login` and `verda skills install`.

### Setup

Verda uses OAuth2 Client Credentials. Generate a `client_id` / `client_secret` pair at [console.verda.com/account/api-keys](https://console.verda.com/account/api-keys) (scope `cloud-api-v1`), then pick one of the resolution paths below.

Option 1 — install the Verda CLI and log in:

```bash
brew install verda-cloud/tap/verda-cli
verda auth login   # writes ~/.verda/credentials which clanker reads
```

Option 2 — environment variables:

```bash
export VERDA_CLIENT_ID="..."
export VERDA_CLIENT_SECRET="..."
export VERDA_PROJECT_ID="..."   # optional
```

Option 3 — `~/.clanker.yaml`:

```yaml
verda:
    client_id: ""
    client_secret: ""
    default_project_id: ""
    default_location: "FIN-01"
    default_ssh_key_id: ""
    ssh_key_path: "~/.ssh/id_ed25519"
```

Option 4 — store in the clanker backend so other machines pick it up automatically:

```bash
clanker credentials store verda --client-id "$VERDA_CLIENT_ID" --client-secret "$VERDA_CLIENT_SECRET"
clanker credentials test verda    # hits /v1/balance through the stored creds
```

### Static Commands

```bash
clanker verda list instances
clanker verda list clusters
clanker verda list volumes
clanker verda list instance-types
clanker verda list locations
clanker verda list containers         # serverless container deployments
clanker verda list jobs               # serverless job deployments
clanker verda balance

clanker verda get instance <uuid|hostname>
clanker verda action start <uuid|hostname>
clanker verda action shutdown <uuid|hostname>
clanker verda action delete <uuid|hostname>   # destructive, requires confirmation
```

### AI Queries

```bash
# Explicit flag
clanker ask --verda "what GPU instances are running?"
clanker ask --verda "how much am I spending this month?"

# Keyword routing (no flag needed when the query mentions verda/datacrunch)
clanker ask "list my verda clusters"

# Default provider — set infra.default_provider: verda in ~/.clanker.yaml
# to route bare `clanker ask "..."` queries through Verda.
```

### Maker (Plan + Apply)

Verda plans use a `verda-api` verb so execution goes through the REST client directly (no CLI dependency). Destructive actions — `DELETE`, `action=delete|discontinue|force_shutdown|delete_stuck|hibernate` — require `--destroyer`.

```bash
# Generate a plan
clanker ask --verda --maker "spin up one H100 in FIN-01 with my default ssh key" | tee plan.json

# Apply an approved plan
clanker ask --apply --plan-file plan.json

# Allow destructive operations (delete instances / discontinue clusters)
clanker ask --verda --maker --destroyer "delete the training instance" | cat
```

### Kubernetes (Instant Clusters)

Verda doesn't have a managed K8s control plane, but its Instant Clusters ship with Kubernetes preinstalled. Clanker registers a `verda-instant` provider under its K8s agent that provisions a cluster and pulls kubeconfig off the head node. From the desktop app, click the "kubeconfig →" button on a Verda cluster in the resource list to get a ready-to-paste `ssh | sed` one-liner.

### MCP

Verda is exposed over MCP as `clanker_verda_ask` and `clanker_verda_list` so any MCP-compatible agent (Claude Desktop, Cursor, Zed, etc) can reach the same surface:

```bash
clanker mcp --transport http --listen :39393
```

## Troubleshooting

AWS auth:

```bash
aws sts get-caller-identity --profile dev | cat
aws sso login --profile dev | cat
```

Config + debug:

```bash
clanker config show | cat
clanker ask "test" --debug | cat
```

### Debug output

Clanker has a single output flag:

- `--debug`: prints progress + internal diagnostics (tool selection, AWS CLI calls, prompt sizes, etc).

Examples:

```bash
clanker ask "what ec2 instances are running" --aws --debug | cat
clanker ask "show github actions status" --github --debug | cat
```

## Notes

- Works on MacOS, Linux and Windows, please report any issues.
