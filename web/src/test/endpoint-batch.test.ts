import { describe, expect, it } from "vitest";
import { batchSummary, queueBatch, taskForRequest } from "../lib/endpointBatch";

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

it("keeps exact task receipts on either side of an unconfirmed request", async () => {
  const batch = await queueBatch(["a", "b", "c"], async (id) => {
    if (id === "b") throw new Error("busy");
    return { task: { id: "task-" + id, agent_id: id } };
  });
  expect(batch.accepted).toEqual([{ agentId: "a", taskId: "task-a" }, { agentId: "c", taskId: "task-c" }]);
  expect(batch.errors).toEqual([{ agentId: "b", message: "busy" }]);
});

it("never substitutes another endpoint or a later task for the requested one", () => {
  const req = { agentId: "a", taskId: "original" };
  const original = { id: "original", agent_id: "a", status: "failed" as const, kind: "scan", requested_at: "" };
  const later = { ...original, status: "done" as const, id: "later" };
  expect(taskForRequest(req, [later, original])).toEqual(original);
  expect(taskForRequest(req, [later, { ...original, agent_id: "b" }])).toBeUndefined();
  expect(batchSummary(1, [{ task: { status: "unexpected" } }], true).kind).not.toBe("finished");
});
