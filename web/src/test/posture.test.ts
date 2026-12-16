import { describe, expect, it } from "vitest";
import { postureFor, coverageIsCurrent } from "../lib/posture";

describe("postureFor", () => {
  it("never says all-clear when remediation status is unavailable", () => {
    expect(postureFor({ remediationKnown: false, open: 0, actionable: 2 }).kind).toBe("unknown");
    expect(postureFor({ remediationKnown: false, open: 0, actionable: 0 }).kind).toBe("unknown");
  });
  it("treats disagreeing counts as unknown, not clear", () => {
    expect(postureFor({ remediationKnown: true, open: 0, actionable: 2 }).kind).toBe("unknown");
  });
  it("withholds all-clear when coverage is missing, incomplete, or stale", () => {
    expect(postureFor({ remediationKnown: true, open: 0, actionable: 0 }).kind).toBe("unknown");
    for (const coverage of [
      { assessed: 1, stale: 0 }, { assessed: 0, incomplete: 0, stale: 0 },
      { assessed: 1, incomplete: 1, stale: 0 }, { assessed: 1, incomplete: 0, stale: 1 },
    ]) {
      expect(postureFor({ remediationKnown: true, coverageComplete: coverageIsCurrent(coverage), open: 0, actionable: 0 }).kind).toBe("unknown");
    }
  });
  it("allows all-clear with current complete coverage and both counts at zero", () => {
    expect(postureFor({ remediationKnown: true, coverageComplete: coverageIsCurrent({ assessed: 1, incomplete: 0, stale: 0 }), open: 0, actionable: 0 }).kind).toBe("clear");
  });
  it("reports open work when there is some", () => {
    expect(postureFor({ remediationKnown: true, open: 3, actionable: 3 }).kind).toBe("open");
  });
});
