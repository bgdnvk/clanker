# Agent v0.4.25 / Server 0.15.56 — Windows Appx false positive and remediation check

Fixes the false positive that mapped the Windows Appx system component
`Microsoft.CredDialogHost` to `microsoft/edge` for CVE-2020-16009, and fixes the
generated PowerShell check that failed on the endpoint.

## Root causes

1. `norm.Candidates` computed a similarity score but never copied it into
   `Candidate.Score`, so evidence always printed `score 0.00` and confidence was
   zero. The similarity algorithm also accepted candidates that shared only the
   publisher word `microsoft`, which is enough for `Microsoft.CredDialogHost` to
   match `microsoft edge` (and other Microsoft products).
2. Ticket generation used the normalized product (`microsoft/edge`) as the
   package name and emitted `Get-Package -Name 'microsoft/edge'`, which fails on
   Windows. Appx packages must be queried with `Get-AppxPackage` using the
   installed package name (`Microsoft.CredDialogHost`). The POSIX-safe package
   token also rejected legitimate Windows display names containing spaces.
3. The API did not pass the inventory `PackageRef` into the ticketing finding,
   so the remediation generator had no access to the installed package name.

## Changes

- Populate `Candidate.Score`, require a product-level token/bigram match after
  removing the candidate vendor tokens, and keep the fuzzy contract (findings
  remain potential, low confidence).
- Carry `PackageRef` through `internal/vuln/api` into `ticketing.Finding`.
- Use the installed package name for Windows commands; inspect Appx packages
  with `Get-AppxPackage -Name '<name>' | Select-Object Name,Version,PackageFullName`;
  keep `Get-Package -Name '<name>' -ErrorAction SilentlyContinue` for registry
  packages.
- Permit spaces/parentheses in Windows package names while still rejecting
  quotes, `$`, backticks, pipes, semicolons and redirection characters.
- Add norm, Appx assessor, ticket renderer and API propagation regression tests.

## Verification

- `go test ./internal/vuln/... ./cmd/clanker-guard-agent -count=1`: pass.
- gosec on changed packages: 0 issues. GitHub CI and Security green on the PR.
- Signed release
  [v0.4.25](https://github.com/derekzacharias/clanker-guard-agent/releases/tag/v0.4.25)
  published; raw and SSHSIG signatures verified with the pinned key.
- All three lab endpoints upgraded to `v0.4.25` preserving identities.
- Live rescan on `Windows11ClankerTestVuln` (`SCAN-20261218T185857Z-f3d0da5f`):
  exit 0, `complete=true`, tool version `0.4.25`, 85 findings, **0**
  `Microsoft.CredDialogHost` findings and **0** findings for CVE-2020-16009.
  `Microsoft.CredDialogHost 10.0.19595.1001` is still present in inventory (the
  inventory gap was fixed without hiding the package).
- Server `clanker-guard:0.15.56` deployed to docker4 advertising agent release
  base `v0.4.25`; health verified locally and at
  `https://clanker.securenetworks.cloud`; all three agents reconnected at
  `0.4.25`.
- A ticket generated for a Windows Appx finding now shows
  `Get-AppxPackage -Name 'Microsoft.CredDialogHost'` instead of the failing
  `Get-Package -Name 'microsoft/edge'`.

Existing GitLab issue #16 was created from the pre-fix false positive; the
finding is absent from the current assessment and the issue can be closed.
