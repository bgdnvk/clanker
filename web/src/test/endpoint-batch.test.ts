import { describe, expect, it } from "vitest";
import { batchSummary, pollBatchStatus, queueBatch, taskForRequest } from "../lib/endpointBatch";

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

it("uses the batch endpoint in bounded chunks and preserves per-target errors", async () => {
  const calls: string[][] = [];
  const batch = await queueBatch(
    Array.from({ length: 1200 }, (_, i) => `a-${i}`),
    async (id) => {
      throw new Error(`single path should not be used for ${id}`);
    },
    async (ids) => {
      calls.push(ids);
      return {
        accepted: ids.filter((_, i) => i !== 1).map((id) => ({ agent_id: id, task_id: `task-${id}`, created: true })),
        errors: ids.filter((_, i) => i === 1).map((id) => ({ agent_id: id, message: "busy" })),
        created: ids.length - 1,
        already_pending: 0,
        failed: 1,
      };
    },
  );
  expect(calls.map((c) => c.length)).toEqual([500, 500, 200]);
  expect(batch.accepted).toHaveLength(1197);
  expect(batch.errors).toHaveLength(3); // one failing target per chunk
  expect(batch.accepted[0]).toEqual({ agentId: "a-0", taskId: "task-a-0" });
});

it("polls large batches through the bounded status endpoint and retains completed receipts", async () => {
  const batch = {
    accepted: [
      { agentId: "a", taskId: "t1" },
      { agentId: "b", taskId: "t2" },
    ],
    errors: [],
  };
  const calls: string[][] = [];
  const first = await pollBatchStatus(batch, [], async (ids) => {
    calls.push(ids);
    return {
      items: [
        { agent_id: "a", host: "host-a", online: true, watching: true, state: "idle", task_id: "t1", status: "done" as const },
        { agent_id: "b", host: "host-b", online: false, watching: false, state: "idle", task_id: "t2", status: "running" as const },
      ],
    };
  });
  expect(calls).toEqual([["t1", "t2"]]);
  expect(first.map((row) => `${row.id}:${row.task?.status}`)).toEqual(["a:done", "b:running"]);

  const second = await pollBatchStatus(batch, first, async (ids) => {
    calls.push(ids);
    return {
      items: [
        { agent_id: "b", host: "host-b", online: false, watching: false, state: "idle", task_id: "t2", status: "done" as const },
      ],
    };
  });
  expect(calls[1]).toEqual(["t2"]);
  expect(second.map((row) => `${row.id}:${row.task?.status}`)).toEqual(["a:done", "b:done"]);
});
