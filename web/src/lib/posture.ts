// postureFor decides what the Overview may say about open work. An all-clear is
// only allowed when remediation status is known AND agrees with the findings
// count. Anything else is unknown, never zero.
export type PostureKind = "unknown" | "clear" | "open";

export function postureFor(input: { remediationKnown: boolean; coverageComplete?: boolean; open: number; actionable: number }): { kind: PostureKind } {
  if (!input.remediationKnown || (input.open === 0 && input.coverageComplete !== true)) return { kind: "unknown" };
  if (input.open === 0 && input.actionable > 0) return { kind: "unknown" }; // the two counts disagree
  if (input.open === 0 && input.actionable === 0) return { kind: "clear" };
  return { kind: "open" };
}

export function coverageIsCurrent(coverage: { assessed: number; incomplete?: number; stale: number }) {
  return coverage.assessed > 0 && coverage.incomplete === 0 && coverage.stale === 0;
}
