import type { Applicability } from "./api";

/**
 * Shared applicability and summary definitions.
 *
 * These mirror internal/vuln/model/applicability.go: an analyst correction
 * (effective_affected) overrides the scanner verdict for display/counting, and
 * only confirmed, validated or probable findings are actionable. Explicitly
 * not-affected records stay visible on request but are excluded from active
 * totals, severity summaries and KEV counts.
 */
export interface FindingLike {
  affected: Applicability | string;
  effective_affected?: Applicability | string;
  severity: string;
  kev?: boolean;
  cisa_kev?: boolean;
}

const ACTIONABLE = new Set(["confirmed_applicability", "validated_behavior", "probable"]);

export function effectiveApplicability(f: FindingLike): string {
  return (f.effective_affected || f.affected || "").toString();
}

export function isNotAffectedFinding(f: FindingLike): boolean {
  return effectiveApplicability(f) === "not_affected";
}

export function isActionableApplicability(a: string): boolean {
  return ACTIONABLE.has(a);
}

export function isActionableFinding(f: FindingLike): boolean {
  return isActionableApplicability(effectiveApplicability(f));
}

export function findingIsKev(f: FindingLike): boolean {
  return Boolean(f.kev ?? f.cisa_kev);
}

export interface FindingSummaryCounts {
  total: number;
  actionable: number;
  kev: number;
  not_affected: number;
  by_severity: Record<string, number>;
}

/** Same quota as the report summary: not_affected excluded everywhere. */
export function summarizeFindings(findings: FindingLike[]): FindingSummaryCounts {
  const out: FindingSummaryCounts = {
    total: 0,
    actionable: 0,
    kev: 0,
    not_affected: 0,
    by_severity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  };
  for (const f of findings) {
    if (isNotAffectedFinding(f)) {
      out.not_affected++;
      continue;
    }
    out.total++;
    out.by_severity[f.severity] = (out.by_severity[f.severity] ?? 0) + 1;
    if (isActionableFinding(f)) out.actionable++;
    if (findingIsKev(f)) out.kev++;
  }
  return out;
}
