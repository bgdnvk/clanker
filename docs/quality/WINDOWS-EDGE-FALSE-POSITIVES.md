# Windows Edge false-positive investigation and cleanup
Date: 2026-12-18 (UTC)
## Summary

The `CVE-2020-16009` finding tracked by GitLab issue #16 was a false positive caused by fuzzy product normalization of the Windows Appx system component `Microsoft.CredDialogHost` to `microsoft/edge`. That defect was fixed in commits `65d8dcd` / merge `9c1abdd` and released as agent `v0.4.25`. The latest live assessment of `Windows11ClankerTestVuln` (`SCAN-20261218T185857Z-f3d0da5f`, agent `0.4.25`) contains no `Microsoft.CredDialogHost` finding and no `CVE-2020-16009` finding, while the inventory still proves the package is installed (`Microsoft.CredDialogHost 10.0.19595.1001`). Historical runs, including the original report `SCAN-20261218T022049Z-0241af81`, remain intact.
The same live report contained 80 `microsoft/edge` findings. They are a second, related false-positive class, corrected here.
## 80 Edge findings: evidence and classification

- Installed inventory on the VM contains exactly one Edge browser package: `Microsoft.MicrosoftEdge.Stable 159.0.4402.55` (Appx). No old Edge/EdgeHTML version, no duplicate Edge package, and no Edge WebView2 Runtime package are installed. `Microsoft.Win32WebViewHost` and `Microsoft.MicrosoftEdgeDevToolsClient` are separate system components and must not be attributed to Edge.
- All 80 findings were `microsoft/edge`, installed version `159.0.4402.55`, `affected=potential`, `confidence=low`, and all came through a fuzzy mapping of `Microsoft.MicrosoftEdge.Stable` (score 0.63).
- All 80 are unique CVEs from 2016 (44) and 2017 (36). Every one of their NVD configurations uses the unbounded legacy `cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*` criterion with no version range. These are pre-Chromium EdgeHTML/Chakra/Internet Explorer scripting-engine advisories; Chromium Edge did not exist until 2020, and NVD later uses version-scoped `microsoft:edge` ranges and `microsoft:edge_chromium` criteria for Chromium Edge.
- None is duplicated (80 unique finding keys/CVEs); none is stale relative to a second installed Edge version; none has insufficient evidence in the sense of missing inventory, but the product-identity match is definitively wrong for the Chromium Edge package. The 80 findings also produced 80 active remediation rows under the wrong asset (`Microsoft.MicrosoftEdge.Stable`) because application findings carried the package name as `Asset` instead of the host.

| Classification | Count | Evidence |
|---|---:|---|
| Confirmed legitimate | 0 | No legacy EdgeHTML/Edge package is installed; all 80 CVEs are pre-Chromium EdgeHTML/Chakra families with unbounded legacy CPE. |
| Confirmed false positive | 80 | `Microsoft.MicrosoftEdge.Stable 159.0.4402.55` is modern Chromium Edge; the unbounded legacy `microsoft:edge:*` CPE must not match it. Fuzzy normalization also reported misleading score/confidence and the findings were never confirmed. |
| Duplicate | 0 | 80 unique CVE IDs; no duplicate inventory record for Edge. |
| Stale or superseded | 0 | Only one Edge package/version is installed; no old Edge record exists in inventory. |
| Insufficient evidence | 0 | Inventory evidence is complete; the mismatch is deterministic product lineage. |

### Per-CVE classification
All rows share the same evidence: CVE year 2016/2017, NVD criterion `cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*` with no version bounds, and installed package `Microsoft.MicrosoftEdge.Stable 159.0.4402.55` (Appx). Classification for every row: **Confirmed false positive (legacy EdgeHTML CPE vs modern Chromium Edge)**.
| CVE | Year | Classification |
|---|---:|---|
| CVE-2016-0102 | 2016 | Confirmed false positive |
| CVE-2016-0105 | 2016 | Confirmed false positive |
| CVE-2016-0109 | 2016 | Confirmed false positive |
| CVE-2016-0110 | 2016 | Confirmed false positive |
| CVE-2016-0111 | 2016 | Confirmed false positive |
| CVE-2016-0116 | 2016 | Confirmed false positive |
| CVE-2016-0123 | 2016 | Confirmed false positive |
| CVE-2016-0124 | 2016 | Confirmed false positive |
| CVE-2016-0125 | 2016 | Confirmed false positive |
| CVE-2016-0129 | 2016 | Confirmed false positive |
| CVE-2016-0130 | 2016 | Confirmed false positive |
| CVE-2016-3203 | 2016 | Confirmed false positive |
| CVE-2016-3244 | 2016 | Confirmed false positive |
| CVE-2016-3246 | 2016 | Confirmed false positive |
| CVE-2016-3248 | 2016 | Confirmed false positive |
| CVE-2016-3273 | 2016 | Confirmed false positive |
| CVE-2016-3274 | 2016 | Confirmed false positive |
| CVE-2016-3289 | 2016 | Confirmed false positive |
| CVE-2016-3293 | 2016 | Confirmed false positive |
| CVE-2016-3296 | 2016 | Confirmed false positive |
| CVE-2016-3319 | 2016 | Confirmed false positive |
| CVE-2016-3322 | 2016 | Confirmed false positive |
| CVE-2016-3326 | 2016 | Confirmed false positive |
| CVE-2016-3327 | 2016 | Confirmed false positive |
| CVE-2016-3388 | 2016 | Confirmed false positive |
| CVE-2016-7181 | 2016 | Confirmed false positive |
| CVE-2016-7190 | 2016 | Confirmed false positive |
| CVE-2016-7194 | 2016 | Confirmed false positive |
| CVE-2016-7195 | 2016 | Confirmed false positive |
| CVE-2016-7196 | 2016 | Confirmed false positive |
| CVE-2016-7198 | 2016 | Confirmed false positive |
| CVE-2016-7199 | 2016 | Confirmed false positive |
| CVE-2016-7202 | 2016 | Confirmed false positive |
| CVE-2016-7203 | 2016 | Confirmed false positive |
| CVE-2016-7204 | 2016 | Confirmed false positive |
| CVE-2016-7206 | 2016 | Confirmed false positive |
| CVE-2016-7208 | 2016 | Confirmed false positive |
| CVE-2016-7209 | 2016 | Confirmed false positive |
| CVE-2016-7227 | 2016 | Confirmed false positive |
| CVE-2016-7239 | 2016 | Confirmed false positive |
| CVE-2016-7240 | 2016 | Confirmed false positive |
| CVE-2016-7241 | 2016 | Confirmed false positive |
| CVE-2016-7242 | 2016 | Confirmed false positive |
| CVE-2016-7243 | 2016 | Confirmed false positive |
| CVE-2017-0002 | 2017 | Confirmed false positive |
| CVE-2017-0011 | 2017 | Confirmed false positive |
| CVE-2017-0012 | 2017 | Confirmed false positive |
| CVE-2017-0017 | 2017 | Confirmed false positive |
| CVE-2017-0023 | 2017 | Confirmed false positive |
| CVE-2017-0028 | 2017 | Confirmed false positive |
| CVE-2017-0033 | 2017 | Confirmed false positive |
| CVE-2017-0034 | 2017 | Confirmed false positive |
| CVE-2017-0065 | 2017 | Confirmed false positive |
| CVE-2017-0066 | 2017 | Confirmed false positive |
| CVE-2017-0068 | 2017 | Confirmed false positive |
| CVE-2017-0069 | 2017 | Confirmed false positive |
| CVE-2017-0093 | 2017 | Confirmed false positive |
| CVE-2017-0135 | 2017 | Confirmed false positive |
| CVE-2017-0140 | 2017 | Confirmed false positive |
| CVE-2017-0152 | 2017 | Confirmed false positive |
| CVE-2017-0196 | 2017 | Confirmed false positive |
| CVE-2017-0200 | 2017 | Confirmed false positive |
| CVE-2017-0203 | 2017 | Confirmed false positive |
| CVE-2017-0205 | 2017 | Confirmed false positive |
| CVE-2017-0208 | 2017 | Confirmed false positive |
| CVE-2017-0221 | 2017 | Confirmed false positive |
| CVE-2017-0224 | 2017 | Confirmed false positive |
| CVE-2017-0227 | 2017 | Confirmed false positive |
| CVE-2017-0228 | 2017 | Confirmed false positive |
| CVE-2017-0229 | 2017 | Confirmed false positive |
| CVE-2017-0230 | 2017 | Confirmed false positive |
| CVE-2017-0231 | 2017 | Confirmed false positive |
| CVE-2017-0233 | 2017 | Confirmed false positive |
| CVE-2017-0234 | 2017 | Confirmed false positive |
| CVE-2017-0235 | 2017 | Confirmed false positive |
| CVE-2017-0236 | 2017 | Confirmed false positive |
| CVE-2017-0238 | 2017 | Confirmed false positive |
| CVE-2017-0240 | 2017 | Confirmed false positive |
| CVE-2017-0241 | 2017 | Confirmed false positive |
| CVE-2017-0266 | 2017 | Confirmed false positive |

## Corrective changes

- `internal/vuln/norm/rules.json` + `norm.go`: deterministic rules for `Microsoft.MicrosoftEdge.Stable` (and beta/dev/canary) map modern Edge Appx to `microsoft/edge_chromium`; registry `Microsoft Edge` versions >=79 are routed to `edge_chromium` by version lineage, while EdgeHTML versions (<=44) stay `microsoft/edge`. Missing/malformed versions stay on the conservative generic product. `Microsoft Edge WebView2 Runtime` maps to `microsoft/edge_webview2`; system components remain unmapped. Fuzzy candidate scores are populated and candidates require product-level similarity, not a shared vendor prefix.
- `internal/vuln/cpe/match.go`: version-scoped NVD `microsoft:edge` criteria remain compatible with `edge_chromium`, while unbounded `edge:*` legacy criteria do not match Chromium Edge. Legacy EdgeHTML targets still match legacy criteria.
- `internal/vuln/apps/assessor.go`: findings now carry the scanned host as `Asset` (not the Appx package name), and duplicate app findings for the same product/version/advisory are collapsed while preserving evidence.
- Regression tests cover Edge/WebView2/system-component normalization, version lineage and malformed versions, CPE boundaries/aliases, legitimate modern Edge Chromium findings, legacy EdgeHTML preservation, duplicate inventory, and host attribution.
## Before/after counts and verification

- Latest live report before this change (`SCAN-20261218T185857Z-f3d0da5f`, agent `0.4.25`): **85 findings** = 80 `microsoft/edge` legacy false positives + 5 fuzzy `microsoft/outlook` legacy false positives (also removed by stricter product-level similarity; not part of the 80 Edge findings).
- Candidate Phase 1 agent `0.4.26-phase1` scan on `Windows11ClankerTestVuln` against the same live endpoint cache: **0 findings**, `complete=true`, 0 Edge findings, 0 CredDialogHost/CVE-2020-16009 findings. No report was uploaded to production as part of this local validation.
- Fixture/regression validation expects legitimate modern Edge Chromium and legacy EdgeHTML findings to remain detectable, and duplicate inventory to produce one finding. See `go test ./internal/vuln/norm ./internal/vuln/cpe ./internal/vuln/apps`.
## GitLab issue #16

Verified and closed with a resolution comment documenting the root cause, corrective commits, live verification and regression coverage. The historical report remains in the `runs` table; no historical or audit data is deleted.

## Remaining live cleanup (not applied to production)

Read-only inspection of the live server database on 2026-12-18 shows historical
remediation rows created before the application-asset fix are still present:
the `CVE-2020-16009` row under `Microsoft.CredDialogHost` is still in state
`detected`, and historical `microsoft/edge` rows remain (including the 80 from
the latest pre-fix report). The live dataset/API already exclude the false
finding from the latest report, but the historical remediation queue rows can
only be reconciled by deploying the corrected server/agent code and running the
supported reconciliation/verification path. No destructive database cleanup was
performed here because production deployment/merge was outside this task's
authorization; this remains the one open live-data item for Phase 1.
