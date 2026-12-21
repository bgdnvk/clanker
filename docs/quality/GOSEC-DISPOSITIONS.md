# gosec finding dispositions

Baseline: Security workflow run 49446776895 (commit `40b60da`), job
`Static analysis (gosec)` with `gosec -exclude=G104 -severity=medium
-confidence=medium ./internal/vuln/...`.

- Original findings: **41**
- Corrected implementation defects: **2**
- Reviewed false positives / accepted behavior with narrow `#nosec` justification: **47**
  (39 baseline + 6 for Windows headless watcher launch/stop, two of which live in Windows-only files + 2 for the GitHub credential config file paths)
- Remaining findings after remediation: **0** (local gosec run, 2026-12-15)

No rule was disabled, no global exclusion was added, and no threshold was
lowered. The workflow command and `G104` exclusion are unchanged.

## Corrected implementation defects

| Finding | Location | Fix |
| --- | --- | --- |
| G301 directory permissions 0755 | `internal/vuln/service/service.go` `installStartupShortcut` | Tightened to `0700`. The per-user Startup folder is created owner-only (Windows enforces ACLs; the POSIX mode is the conservative default). |
| G306 file permissions 0644 | `internal/vuln/service/service.go` `installStartupShortcut` | Tightened the per-user `.cmd` launcher to `0600`; only the owning user needs to read it. |

## Reviewed exceptions — narrow `#nosec` annotations

Every annotation names only the flagged rule and carries its justification on
the affected line. Each was reviewed against the actual code path.

### Observation-only TLS probing — G402 (2)

`internal/vuln/netscan/netscan.go` `observeTLS` and `observeHTTP` deliberately
skip certificate verification: the scanner records the certificate a target
presents and reports validation problems as findings. These connections never
send credentials or trust the peer. Previously bare `//nolint:gosec` comments
did not suppress gosec; they now carry `#nosec G402` with that justification.

### Network and static-file boundaries — G704 (2), G703 (2), G705 (1)

| Location | Disposition | Why it is not a defect |
| --- | --- | --- |
| `internal/vuln/api/fleet.go` artifact mirror (`NewRequestWithContext`, `Do`) | G704 false positive | Upstream origin is the operator-configured `ReleaseBase`; only `version` and `asset` come from the request, and both must match `releaseArtifactName` (bounded `[A-Za-z0-9._-]{1,80}`). The mirror serves public release artifacts; agents verify signature and SHA-256. |
| `internal/vuln/api/api.go` static SPA (`os.Stat`, `http.ServeFile`) | G703 false positive | `full` is `filepath.Join(WebDir, filepath.Clean(URL.Path))` and rejected unless it stays inside `WebDir` (or is `index.html`). |
| `internal/vuln/api/handlers.go` `handleReport` (`w.Write`) | G705 false positive | Payload is stored report JSON with `Content-Type: application/json; charset=utf-8`; it is never rendered as HTML. |

### Detached background work — G118 (2)

`internal/vuln/api/syncregistry.go` and `internal/vuln/api/handlers.go`
intentionally detach sync/feed jobs from the request that started them so a
browser refresh cannot cancel a running sync. Both jobs are tracked in the
server registry / job manager and are cancellable through their own context.

### Subprocess invocations — G204 (7), G702 (1)

| Location | Why it is safe |
| --- | --- |
| `internal/vuln/api/intsnapshot.go` snapshot builder | Re-executes this binary (`os.Executable`) with its own argument vector. No shell, no untrusted path; flagged for both G204 and G702. |
| `internal/vuln/service/service.go` `execRunner` | Callers pass fixed service-manager command names and argument slices (`systemctl`, `schtasks`, `tasklist`, `launchctl`, …); no shell interpolation. |
| `internal/vuln/service/watcher_other.go` | Executes the installed agent binary with fixed `watch --config` arguments. |
| `internal/vuln/agent/restart_watcher_other.go` / `restart_watcher_windows.go` | Same detached agent restart with the installed binary path and fixed arguments; on Windows it runs through `conhost.exe --headless`. |
| `internal/vuln/service/watcher_windows.go` | Launches the installed agent under `conhost.exe --headless`, and runs a fixed `powershell -Command` that stops the watcher matching the exact config path passed through the environment. No user shell interpolation. |
| `internal/vuln/sbom/image.go` (save, inspect) | Invokes the docker CLI directly with an argument array; image reference is a separate argument, not shell text. |
| `internal/vuln/inventory/inventory.go` `run` | Callers pass fixed inventory helper commands and arguments; no scanned data is interpolated, and there is no shell. |

### SQL construction — G202 (1)

`internal/vuln/intel/store.go` `ListAudit` concatenates only fixed clause
fragments (`action = ?`, `actor = ?`, `ORDER BY ... LIMIT ?`) and passes every
value as a query parameter. No user input is concatenated into SQL.

### File paths — G304 (18)

The flagged reads/opens use paths from trusted operator configuration or from
internal locations created by the process itself:

- operator-provided inputs: auth/credential files (`internal/vuln/auth/auth.go`,
  `internal/vuln/ticketing/config.go`), scope document (`internal/vuln/scope/scope.go`),
  SBOM/manifest document (`internal/vuln/sbom/sbom.go`), report output path
  (`internal/vuln/scan/scan.go`);
- explicit scan root derived paths (`internal/vuln/inventory/os.go`,
  `internal/vuln/inventory/distro.go`) and the temporary winget export file
  created inside the collector (`internal/vuln/inventory/other.go`);
- internal cache/snapshot metadata under the configured cache directory
  (`internal/vuln/api/intsnapshot.go`);
- the agent's own enrollment config, queue directory and log file
  (`internal/vuln/agent/agent.go`, `queue.go`, `admin.go`).

Each call site carries a narrow `#nosec G304` comment naming its trusted
source. No request-controlled web path reaches any of these calls.

### Credential document marshaling — G117 (1)

`internal/vuln/auth/auth.go` marshals the credential document (session signing
key and password records) only to write the configured `0600` auth file. The
struct is never returned by an API response; `SanitizeConfig` and auth handlers
expose only public metadata. The key must persist to survive restart.

## Repo-wide baseline and CI scope

The Security workflow gates `./internal/vuln/...` and `./internal/securefile/...`
(the Clanker Guard product and its credential-file helpers). A repo-wide run
(`gosec -exclude=G104 -severity=medium -confidence=medium ./...`) at the 0.15.60
baseline reports **271 inherited findings across 615 files** in the upstream
`bgdnvk/clanker` CLI packages (`internal/ai`, `internal/onboarding`,
`internal/config`, etc.). Those packages are outside the Guard product surface
and will not be suppressed with blanket exclusions or `#nosec`; they are
tracked as inherited baseline debt in `CLANKER_IMPROVEMENT_BACKLOG.md` (P2-9)
until each file is triaged or moved out of the product build. The Guard gate
must remain at zero findings: new findings in Guard code fail the workflow, and
any `#nosec` addition requires a narrow justification in this document.


## 2026-12-21 baseline

Security job scope is now `./internal/vuln/... ./internal/securefile/...
./internal/secretbox/...` with gosec v2.30.0 (pinned) and 0 remaining
findings (54 narrowly justified `#nosec` annotations). The additional
annotations cover operator-configured credential/catalog file paths and
read-only SQLite spool files introduced by P2-2/P2-5/P2-7; each names its
specific rule and trusted source. The inherited CLI baseline outside the Guard
scope remains tracked in P2-9/P3-5 and is not suppressed.
