import { describe, expect, it } from "vitest";
import { postureFor } from "../lib/posture";

describe("postureFor", () => {
  it("never says all-clear when remediation status is unavailable", () => {
    expect(postureFor({ remediationKnown: false, open: 0, actionable: 2 }).kind).toBe("unknown");
    expect(postureFor({ remediationKnown: false, open: 0, actionable: 0 }).kind).toBe("unknown");
  });
  it("treats disagreeing counts as unknown, not clear", () => {
    expect(postureFor({ remediationKnown: true, open: 0, actionable: 2 }).kind).toBe("unknown");
  });
  it("allows all-clear only when both counts agree on zero", () => {
    expect(postureFor({ remediationKnown: true, open: 0, actionable: 0 }).kind).toBe("clear");
  });
  it("reports open work when there is some", () => {
    expect(postureFor({ remediationKnown: true, open: 3, actionable: 3 }).kind).toBe("open");
  });
});
