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
      text: `${n} ${n === 1 ? "endpoint" : "endpoints"} could not be found; their outcome is unknown.`,
    };
  }
  const statuses = found.map((a) => a.task?.status ?? "");
  if (statuses.some((s) => s === "" || s === "queued" || s === "running")) {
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
