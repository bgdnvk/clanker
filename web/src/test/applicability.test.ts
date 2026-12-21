import { describe, expect, it } from "vitest";
import { effectiveApplicability, isActionableFinding, isNotAffectedFinding, summarizeFindings } from "../lib/applicability";

describe("shared applicability definitions", () => {
  it("excludes not_affected and non-actionable verdicts from canonical counts", () => {
    const findings = [
      { affected: "confirmed_applicability", severity: "critical", kev: true },
      { affected: "probable", severity: "high", kev: false },
      { affected: "potential", severity: "medium", kev: false },
      { affected: "needs_investigation", severity: "medium", kev: false },
      { affected: "not_affected", severity: "low", kev: true },
    ];
    const s = summarizeFindings(findings);
    expect(s.total).toBe(4);
    expect(s.actionable).toBe(2);
    expect(s.kev).toBe(1);
    expect(s.not_affected).toBe(1);
    expect(s.by_severity.low).toBe(0);
  });

  it("lets an analyst correction override the scanner verdict", () => {
    const corrected = { affected: "confirmed_applicability", effective_affected: "not_affected", severity: "high" };
    expect(effectiveApplicability(corrected)).toBe("not_affected");
    expect(isNotAffectedFinding(corrected)).toBe(true);
    expect(isActionableFinding(corrected)).toBe(false);
    const warning = { affected: "needs_investigation", effective_affected: "probable", severity: "medium" };
    expect(effectiveApplicability(warning)).toBe("probable");
    expect(isActionableFinding(warning)).toBe(true);
  });
});
