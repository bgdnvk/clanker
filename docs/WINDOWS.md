# Windows assessment

Windows endpoints are assessed by the same agent and reported into the same findings, remediation
and ticket workflows as Linux. This document describes what is collected, how a Windows finding is
decided, how sources disagree, and what is still not covered.

---

## 1. What the agent collects

| Source | Collected | Notes |
| Registry `CurrentVersion` | product, edition, display version, build number, UBR, full build, major/minor, installation type, servicing branch | e.g. `Windows 11 Pro`, `23H2`, `10.0.22631.6199` |
| Processor / asset identity | architecture | registry, asset inventory |
| `Get-HotFix` / `Win32_QuickFixEngineering` | installed KB identifiers | a permission failure is recorded, not silently empty |
| CBS registry and DISM `/Get-Packages` | servicing packages, versions, state and release type | CBS is a fast fallback; DISM adds release type/state when available |
| Windows Update Agent history | recent install and uninstall events (up to 200) | supplemental evidence; uninstall events are retained as evidence, not treated as active installs |
| **Windows Update Agent** (COM) | applicable, not-installed updates with KB IDs, MSRC severity, classification, reboot behaviour | read-only `Search("IsInstalled=0 and IsHidden=0 and Type='Software'")`; nothing is downloaded or installed |
| `Get-AppxPackage` | MSIX / Store packages | per-user: only the packages of the account running the scan are visible |
| Registry Uninstall hives | 32/64-bit and per-user desktop applications | Edge, Chrome, Office, VMware Tools, runtimes |
| NDP / shared FX keys | .NET Framework and runtime versions | |
| CBS / WU / pending-file-rename keys | pending reboot state | a staged-but-unapplied update is visible as such |

Nothing is written to the host: no update is downloaded, installed or removed, no policy is changed
and no reboot is initiated. `Win32_Product` is never used (it triggers MSI reconfiguration).

Older agents that report only `Build`, `InstalledUpdates`, `MissingUpdates` and `WUAStatus` remain
supported: the full build string is parsed into major/minor/build/UBR and build correlation runs the
same way. New fields are additive.

## 2. Multi-source detection

Three independent sources are correlated. WUA is supporting evidence, not the sole authority.

```
A. Installed OS build + UBR
   + Microsoft CVRF FixedBuild thresholds (MSRC)
       → CVE patched or unpatched at this servicing level

B. Installed update inventory
   Get-HotFix / CBS / DISM / Windows Update history
       → supporting evidence, conflict detection, diagnostics

C. Windows Update Agent missing security updates
   WUA says "KB X applicable and not installed"
       → map KB X to CVEs and cross-check against A
       → if A says the installed build already contains the fix, the
          historical missing KB is superseded and does NOT become a finding
```

### Detection method A — build analysis

`Microsoft Security Update Guide` CVRF `Remediation/FixedBuild` is ingested for each KB/product/CVE
and stored in `msrc_fixes.fixed_build`. A host matches a CVRF product by family, release (Windows
10/11) and architecture; server products match by year family. A CVE is:

* **patched** when the installed build (`major.minor.build.UBR`) is at or above the lowest matching
  `FixedBuild` for this product;
* **confirmed vulnerable** when the installed build is below the fixed build;
* **uncertain/unable to assess** when the matched advisory fix has no usable `FixedBuild`, the build
  is malformed, the product is outside the advisory window, or the advisory data is missing/stale.

Build analysis is authoritative for cumulative Windows security updates because the installed build
is the actual servicing level. It works even when WUA is disabled, cannot reach Windows Update, is
pointed at WSUS that has not approved an update, or the host is offline with cached advisories.
It does not rely on generic NVD/CPE matching for OS cumulative updates.

### Detection method B — installed update analysis

Installed KB identifiers are normalized into `installed_updates` plus per-source detail records
(`hotfix`, `cbs`, `dism`, `wua_history`). A Windows Update history uninstall event is preserved as
evidence but does not count as an active installed update. CBS/DISM package versions (such as
`Package_for_RollupFix` build `22621.6199.1.16`) are retained as servicing evidence. Because
Get-HotFix, CBS, DISM and WU history can each be incomplete, the installed OS build is the final
arbiter for cumulative updates; contradictions remain visible in diagnostics.

### Detection method C — Windows Update Agent

WUA missing security updates are still mapped KB → CVEs. They are cross-checked against build
decisions:

* if the installed build is **below** the fixed build, WUA evidence is merged with the build finding
  (one finding, both evidence sources);
* if the installed build is **at or above** the fixed build, the WUA claim is recorded as
  `superseded` with a per-CVE reason and does not create a finding;
* if build evidence cannot decide (for example older advisory cache without fixed-build data), the
  WUA finding is kept with WUA evidence and documented lower confidence;
* missing security updates with no CVE mapping for the matched product remain indeterminate
  coverage limitations (e.g. a .NET update that MSRC does not list under the OS product).

### Deduplication

Findings are keyed by ecosystem + product + installed version + CVE during correlation, and the
Windows assessor merges build and WUA evidence before returning results. Multiple detection methods
therefore produce one finding with `detection_method: "windows_build+windows_update"` and combined
evidence; they do not create duplicate CVE findings.

## 3. Evidence precedence, confidence and disagreement

Precedence when sources disagree:

1. **Installed OS build + Microsoft `FixedBuild`** decides cumulative OS patch status. A missing
   historical KB is not a vulnerability when the installed build already includes its fix.
2. **WUA applicability** decides CVEs that build evidence cannot decide (no fixed-build metadata or
   product mapping outside the OS build), and adds supporting evidence when both agree.
3. **Installed KB/package inventory** is supporting evidence, not a standalone vulnerability verdict.

Confidence:

* `high` — valid build + fresh synced advisory data + matching product/fixed build; or WUA
  applicability evidence with matching CVE advisory.
* `medium` — positive finding derived from stale/partial or un-synced advisory data, or a WUA-only
  finding when build correlation is unavailable.
* Findings are never created from missing evidence. Missing, stale, malformed or contradictory
  evidence is recorded in coverage limitations and scan diagnostics; it is not presented as a clean
  result.

Disagreements are explicit:

* WUA reports zero missing updates but build analysis finds CVEs fixed above the installed build →
  warning "build evidence takes precedence" and findings are kept.
* WUA reports a missing KB whose fixes are already in the installed build → exclusion with status
  `superseded` and warning; no finding.
* WUA unavailable or WSUS-restricted → limitation and diagnostic warning; build findings still run.
* Successful WUA query with zero missing updates does **not** by itself mean fully patched.

## 4. Advisory data

`clanker-guard-agent feeds update --with-msrc` (on by default on Windows) imports Microsoft's
Security Update Guide CVRF documents and keeps CVRF `FixedBuild`, restart requirement, supersedence
and advisory URL alongside KB/product/CVE rows.

* the last **24 months** by default (`--msrc-months`), up to **132** months (full published history);
* first sync imports the requested window; later syncs refresh the newest two bundles and skip
  already-imported older bundles, so daily scans stay fast while history is retained;
* old caches are migrated additively (`fixed_build`, `restart_required` columns); documents that were
  previously stored without `FixedBuild` are re-fetched once;
* the sync state records documents available, imported and skipped, plus stored total; failed
  documents are recorded and make build evidence partial/incomplete;
* `feeds status` warns when the last sync is older than 35 days.

Scans refresh MSRC when online and the sync is older than 24 hours, the stored window is smaller
than the default, or fixed-build metadata is missing. Offline scans use cached advisories and say so
when the cache is missing/stale.

## 5. What a Windows finding contains

Hostname, product, CVE, installed build, required fixed build (`required_build`), fixing KB
(`fixed_version`), detection method, detected OS/release/architecture, relevant installed updates,
supersedence, Microsoft severity/CVSS, evidence (build, fixed build, installed build, update, advisory
link, optional WUA update), confidence, last assessment timestamp, human-readable explanation and
remediation naming Windows Update / Microsoft Update Catalog and restart requirement.

## 6. Lifecycle, reopening and completeness

Two independent scopes are reported for Windows:

* `windows_build` — installed build/UBR + installed-update + Microsoft advisory correlation;
* `windows_updates` — Windows Update Agent missing-update query and KB→CVE mapping.

A failure in one scope does not invalidate the other, and absence of a finding only moves a
remediation item toward verification when that item's evidence scope is complete in the current
scan. Therefore:

* a WUA outage does not stop build-based detection (positive findings are kept), and does not
  resolve WUA-only items;
* stale/missing/partial advisory data marks `windows_build` incomplete, so a scan with no findings
  cannot silently resolve prior build findings;
* failed or incomplete scans never move existing items to resolved.

The remediation lifecycle is `detected → pending verification → resolved`; a later complete scan
that no longer reports a finding moves the item to pending verification and the verification API
resolves it. If the same finding reappears (including after a cumulative update is uninstalled and
the build rolls back), the existing item reopens as `detected` with a `reopened` note instead of a
duplicate item. Historical reports and remediation receipts remain intact.

## 7. Scan diagnostics

Every Windows report carries `windows_diagnostics` and the report view renders **Windows scan
diagnostics**:

* detected product, edition, display version, architecture, installation type, servicing channel;
* major/minor, build number, UBR, full build, build validity;
* support lifecycle status and notes;
* installed update count and per-source counts, missing update count, WUA query status;
* advisory freshness, document count, oldest/newest document, fixed-build row count;
* CVEs evaluated, CVEs excluded, confirmed vulnerable, build findings, WUA findings, merged
  multi-source evidence, uncertain assessments, reopened/remediated counts;
* per-CVE exclusion records with status (`patched`, `superseded`, `uncertain`), reason, fixed build,
  KB, document and method;
* warnings/limitations and build confidence.

Structured reconciliation logs record report id, host, build/UBR, evaluated/excluded/confirmed
counts, reopened and remediated counts.

## 8. Capability answers

| Question | Answer |
| Windows vulnerable without Windows Update connectivity? | **Yes.** Build/UBR + cached MSRC fixed-build correlation. |
| WUA services disabled? | **Yes.** Build analysis runs; WUA limitation is recorded and WUA scope is incomplete. |
| Disconnected / air-gapped? | **Yes with cached advisories** (`--offline`); missing or stale cache is reported, not treated as clean. |
| WSUS has not approved an applicable update? | **Yes.** Build correlation does not depend on WSUS approval/missing-update results. |
| WUA returns incomplete/inaccurate results? | **Yes.** Build evidence takes precedence for cumulative fixes; disagreements are logged. |
| Uninstalling a security update? | **Yes.** Lower build/UBR makes CVEs fixed above it reappear after the removal takes effect/reboot. |
| Independent build vulnerability decision? | **Yes.** Compare installed build to CVRF `FixedBuild` for the matched product. |
| Distinguish installed, superseded, missing, nonapplicable? | **Partially.** Build decisions distinguish patched/superseded/vulnerable; installed-update sources are recorded separately; unsupported products are explicitly unable to assess. |
| Unsupported Windows OS? | **Best effort.** Lifecycle status is explicit; detection is limited to imported advisory history and fixed-build metadata. Older history can be imported with `--msrc-months`. |
| Misinterpret WUA zero missing as secure? | **No.** Build analysis is required for a clean build verdict; WUA success alone does not produce a clean build statement. |

## 9. Known limitations

* Offline Windows Update Agent catalogs: pass `--windows-catalog <wsusscn2.xml|wsusscn2.cab>` on the
  agent scan (or set `CLANKER_GUARD_WINDOWS_CATALOG`). Extracted WSUSSCN2 XML is parsed directly;
  `.cab` files are extracted with `cabextract`, Windows `expand.exe` or `7z` when present. The
  catalog supplies missing-update applicability when WUA is unavailable and is merged idempotently
  when both exist. The catalog file itself must come from a trusted Microsoft source; signature
  verification of the cabinet is left to the operator/host tooling and is not performed by this
  parser.
* Build correlation is limited to the imported Microsoft advisory window (default 24 months;
  configurable up to 132). A host older than the window is reported incomplete rather than assumed
  patched; import more history for very old/unsupported systems.
* CVRF `FixedBuild` coverage varies by update/product; fixes without a usable fixed build are
  reported uncertain and do not become findings.
* The support-lifecycle table is a conservative embedded reference for common Windows client/server
  releases; unknown products report `unknown` lifecycle status. It is context, not a vulnerability
  verdict.
* Non-OS WUA updates (e.g. .NET Framework) are not mapped to OS fixed builds; they remain visible
  as indeterminate missing updates unless MSRC names the matched OS product.
* Windows Update history is bounded to the most recent 200 entries and is supplemental; CBS/DISM
  package naming varies across Windows versions/locales.
* Per-binary verification compares the **build branch** of core OS binaries reported by the agent
  (`System32\ntdll.dll`, `kernel32.dll`, `kernelbase.dll`) with the registry build. Windows enablement-package shared bases are understood (Windows 10 19041–19045, Windows 11 22621–22635, Windows 11 26100–26200); `winver.exe` is ignored because its file version is intentionally static.
  Component file versions are serviced independently and may have older revisions than the OS UBR
  (for example KB5068865 on OS build 22631.6199 ships `kernel32.dll` 22621.5415 alongside
  `ntoskrnl.exe` 22621.6199); a same-branch older revision is not flagged. Only a cross-branch
  binary mismatch is treated as a partial-install limitation and makes build evidence incomplete.
  Arbitrary binaries are not inspected.
* Hidden Windows updates (`IsHidden=1`) are excluded from WUA applicability by design; when present
  the count is shown in diagnostics and a coverage limitation is recorded. A clean WUA note is
  suppressed whenever hidden updates exist or build analysis is uncertain.
* The embedded `.NET Framework` / runtime mapping covers shared frameworks and known NDP release
  numbers; custom components may still fall back to fuzzy matching. Non-OS WUA updates without an
  OS CVE mapping remain indeterminate limitations.
* Container image scanning is local `docker save` only; containerd/CRI and remote image registries
  are not pulled. Unsupported package databases (for example RPM Berkeley DB) are reported in
  coverage limitations rather than silently skipped.
