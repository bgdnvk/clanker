import type { AgentTask, EnrolledAgent } from "./api";

export type EndpointBatch = {
  accepted: { agentId: string; taskId: string }[];
  errors: { agentId: string; message: string }[];
};

export async function queueBatch(
  ids: string[],
  queue: (id: string) => Promise<{ task: Pick<AgentTask, "id" | "agent_id"> }>,
): Promise<EndpointBatch> {
  const result: EndpointBatch = { accepted: [], errors: [] };
  for (const agentId of ids) {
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
