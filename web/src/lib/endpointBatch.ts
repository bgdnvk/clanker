import { ApiError, type AgentTask, type AgentTaskStatus, type EnrolledAgent, type ScanBatchResponse } from "./api";

export type EndpointBatch = {
  accepted: { agentId: string; taskId: string }[];
  errors: { agentId: string; message: string }[];
};

const BATCH_CHUNK = 500;

/**
 * Queue one or many endpoint scans. When the server exposes the batch endpoint
 * the selection is sent in bounded chunks instead of one request per endpoint;
 * older servers fall back to the single-endpoint route.
 */
export async function queueBatch(
  ids: string[],
  queue: (id: string) => Promise<{ task: Pick<AgentTask, "id" | "agent_id">; created?: boolean }>,
  queueMany?: (ids: string[]) => Promise<ScanBatchResponse>,
): Promise<EndpointBatch> {
  const result: EndpointBatch = { accepted: [], errors: [] };
  const unique = Array.from(new Set(ids));
  if (!queueMany) {
    for (const agentId of unique) {
      try {
        const { task } = await queue(agentId);
        if (!task?.id || task.agent_id !== agentId) throw new Error("The server did not confirm this request.");
        result.accepted.push({ agentId, taskId: task.id });
      } catch (err) {
        result.errors.push({ agentId, message: err instanceof Error ? err.message : String(err) });
      }
    }
    return result;
  }
  for (let start = 0; start < unique.length; start += BATCH_CHUNK) {
    const chunk = unique.slice(start, start + BATCH_CHUNK);
    try {
      const response = await queueMany(chunk);
      if (!response || !Array.isArray(response.accepted) || !Array.isArray(response.errors)) {
        throw new Error("The server did not return a batch result.");
      }
      for (const item of response.accepted) {
        if (!item?.agent_id || !item?.task_id) {
          result.errors.push({ agentId: item?.agent_id ?? "unknown", message: "The server did not confirm this request." });
          continue;
        }
        result.accepted.push({ agentId: item.agent_id, taskId: item.task_id });
      }
      for (const item of response.errors) {
        result.errors.push({ agentId: item.agent_id, message: item.message || "Request failed" });
      }
    } catch (err) {
      const missing = err instanceof ApiError && [404, 405, 501].includes(err.status);
      if (missing) {
        for (const agentId of chunk) {
          try {
            const { task } = await queue(agentId);
            if (!task?.id || task.agent_id !== agentId) throw new Error("The server did not confirm this request.");
            result.accepted.push({ agentId, taskId: task.id });
          } catch (singleErr) {
            result.errors.push({ agentId, message: singleErr instanceof Error ? singleErr.message : String(singleErr) });
          }
        }
      } else {
        const message = err instanceof Error ? err.message : String(err);
        for (const agentId of chunk) result.errors.push({ agentId, message });
      }
    }
  }
  return result;
}

export function taskForRequest(
  request: EndpointBatch["accepted"][number],
  tasks: AgentTask[] = [],
) {
  return tasks.find((task) => task.agent_id === request.agentId && task.id === request.taskId);
}

// Keep completed receipts while polling pending tasks. A missing task or failed
// read must never inherit the current status of another task on the same agent.
export async function pollBatch(
  batch: EndpointBatch,
  previous: EnrolledAgent[],
  fetchEvents: (id: string) => Promise<{ agent: EnrolledAgent; tasks?: AgentTask[] }>,
): Promise<EnrolledAgent[]> {
  const rows: EnrolledAgent[] = [];
  for (const req of batch.accepted) {
    const prior = previous.find((a) => a.id === req.agentId && a.task?.id === req.taskId);
    if (prior?.task?.status === "done" || prior?.task?.status === "failed") {
      rows.push(prior);
      continue;
    }
    try {
      const { agent, tasks } = await fetchEvents(req.agentId);
      const task = taskForRequest(req, tasks ?? []);
      if (agent.id === req.agentId && task) rows.push({ ...agent, task });
    } catch {
      // Leave missing evidence out of the summary and retry on the next poll.
    }
  }
  return rows;
}

// batchSummary states what a multi-endpoint scan request is doing. "Finished"
// is only said when every requested endpoint has a completed task. Loading,
// missing endpoints and failures are reported as what they are.
export type BatchKind = "empty" | "loading" | "missing" | "pending" | "failed" | "finished";

export function batchSummary(
  requested: number,
  found: { task?: { status?: string } | null }[],
  loaded: boolean,
): { kind: BatchKind; text: string } {
  if (requested === 0) return { kind: "empty", text: "" };
  if (!loaded) return { kind: "loading", text: "Waiting for the endpoint state…" };
  if (found.length < requested) {
    const n = requested - found.length;
    return {
      kind: "missing",
      text: `${n} ${n === 1 ? "task" : "tasks"} could not be found. The outcome is unknown.`,
    };
  }
  const statuses = found.map((a) => a.task?.status ?? "");
  if (statuses.some((s) => s !== "done" && s !== "failed")) {
    return {
      kind: "pending",
      text: "A reachable endpoint starts the scan immediately. An unreachable one has no agent listening for work: run `clanker-guard-agent watch` on it (copy the command above) and the request starts the moment it connects.",
    };
  }
  const failed = statuses.filter((s) => s === "failed").length;
  if (failed > 0) {
    return {
      kind: "failed",
      text: `${failed} ${failed === 1 ? "scan" : "scans"} failed. The endpoint shows the reason above; the partial reports are kept as evidence.`,
    };
  }
  return { kind: "finished", text: "Finished. The reports are in Reports and the findings are in Vulnerabilities." };
}

function queuedAgentFromStatus(item: AgentTaskStatus): EnrolledAgent {
  return {
    id: item.agent_id,
    host: item.host,
    os: item.os ?? "",
    version: "",
    state: (item.state || "enrolled") as EnrolledAgent["state"],
    phase: item.phase ?? "",
    percent: item.percent ?? 0,
    message: item.note ?? "",
    findings: 0,
    last_report_id: item.report_id ?? "",
    enrolled_at: "",
    online: item.online,
    watching: item.watching,
    revoked: false,
    task: {
      id: item.task_id,
      agent_id: item.agent_id,
      kind: "scan",
      status: item.status,
      requested_at: "",
      report_id: item.report_id,
      note: item.note,
    },
  };
}

const STATUS_CHUNK = 2000;

// pollBatchStatus updates a large queued batch in bounded requests. Completed
// receipts are kept from the previous poll, so only outstanding work is asked
// about again.
export async function pollBatchStatus(
  batch: EndpointBatch,
  previous: EnrolledAgent[],
  fetchStatus: (taskIds: string[]) => Promise<{ items: AgentTaskStatus[] }>,
): Promise<EnrolledAgent[]> {
  const byAgent = new Map<string, EnrolledAgent>();
  for (const agent of previous) {
    if (agent.task?.id) byAgent.set(`${agent.id}|${agent.task.id}`, agent);
  }
  const pending = batch.accepted.filter((req) => {
    const prior = byAgent.get(`${req.agentId}|${req.taskId}`);
    return prior?.task?.status !== "done" && prior?.task?.status !== "failed";
  });
  if (pending.length > 0) {
    const taskIds = pending.map((r) => r.taskId);
    for (let start = 0; start < taskIds.length; start += STATUS_CHUNK) {
      const chunk = taskIds.slice(start, start + STATUS_CHUNK);
      try {
        const res = await fetchStatus(chunk);
        for (const item of res.items ?? []) {
          if (!item.task_id || !item.agent_id) continue;
          byAgent.set(`${item.agent_id}|${item.task_id}`, queuedAgentFromStatus(item));
        }
      } catch {
        // Retry on the next poll; keep already-known rows.
      }
    }
  }
  const rows: EnrolledAgent[] = [];
  for (const req of batch.accepted) {
    const row = byAgent.get(`${req.agentId}|${req.taskId}`);
    if (row) rows.push(row);
  }
  return rows;
}
