import { describe, expect, it } from "vitest";
import { batchSummary } from "../lib/endpointBatch";

describe("batchSummary", () => {
  it("does not say Finished while endpoint state is loading", () => {
    expect(batchSummary(2, [], false).kind).toBe("loading");
  });
  it("does not say Finished when an endpoint is missing", () => {
    const s = batchSummary(2, [{ task: { status: "done" } }], true);
    expect(s.kind).toBe("missing");
    expect(s.text).toMatch(/could not be found/);
  });
  it("is pending while any endpoint is queued, running or unclaimed", () => {
    expect(batchSummary(2, [{ task: { status: "done" } }, { task: { status: "running" } }], true).kind).toBe("pending");
    expect(batchSummary(1, [{ task: null }], true).kind).toBe("pending");
  });
  it("reports failures instead of a finished message", () => {
    const s = batchSummary(2, [{ task: { status: "done" } }, { task: { status: "failed" } }], true);
    expect(s.kind).toBe("failed");
    expect(s.text).toMatch(/1 scan failed/);
  });
  it("says Finished only when every endpoint is done", () => {
    expect(batchSummary(2, [{ task: { status: "done" } }, { task: { status: "done" } }], true).kind).toBe("finished");
  });
});
