# ADR 0003 — Windows cumulative patch verdicts use build precedence

- **Status:** Accepted (2026-12-21)
- **Context:** Windows cumulative security updates can be reported four ways:
  installed OS build/UBR, Windows Update Agent applicability, installed KB
  inventory (Get-HotFix/CBS/DISM) and MSRC CVRF fixed-build metadata. Those
  sources disagree after superseded updates, pending reboots, WUA disabling or
  stale history.
- **Decision:** The installed OS build/UBR compared against branch-scoped MSRC
  CVRF `FixedBuild` thresholds is authoritative for cumulative OS CVEs. WUA is
  supporting evidence; missing WUA updates whose fixed build is already included
  are retained as superseded exclusions. Installed KB inventory is evidence, not
  a verdict. A cross-branch fixed build is `not_applicable` rather than
  "patched"; an ambiguous or malformed release refuses a patched verdict and is
  marked incomplete. Every disagreement and exclusion is recorded in
  `windows_diagnostics`, and positive WUA clean notes are suppressed when build
  evidence is incomplete or hidden updates exist.
- **Consequences:** A patched host is not falsely reported vulnerable, and a
  system with incomplete or contradictory evidence is not falsely reported
  clean. Pending reboot and cross-branch core-binary checks qualify the build
  scope explicitly (component revisions are serviced independently and are not
  compared to the OS UBR); live validation of a removable LCU is still tracked
  separately.
