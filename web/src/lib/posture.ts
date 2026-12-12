// postureFor decides what the Overview may say about open work. An all-clear is
// only allowed when remediation status is known AND agrees with the findings
// count. Anything else is unknown, never zero.
export type PostureKind = "unknown" | "clear" | "open";

export function postureFor(input: { remediationKnown: boolean; open: number; actionable: number }): { kind: PostureKind } {
  if (!input.remediationKnown) return { kind: "unknown" };
  if (input.open === 0 && input.actionable > 0) return { kind: "unknown" }; // the two counts disagree
  if (input.open === 0 && input.actionable === 0) return { kind: "clear" };
  return { kind: "open" };
}
