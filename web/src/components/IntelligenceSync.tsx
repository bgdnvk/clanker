import { ChevronDown, Loader2, RefreshCw, ShieldCheck, TriangleAlert, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, friendlyError, type IntelSyncHistoryRow, type IntelSyncSource } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { formatBytes, formatDate, relativeTime } from "../lib/format";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Banner } from "./ui/Feedback";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";
import { Select } from "./ui/Field";
import { useToast } from "./ui/Toast";
import { cn } from "../lib/cn";

// Adaptive polling: fast while anything is running, slow otherwise. No
// fabricated numbers anywhere — every value comes from the backend registry.
const ACTIVE_POLL_MS = 1500;
const IDLE_POLL_MS = 30000;

type Tone = "ok" | "active" | "warn" | "bad" | "muted";

function isRunning(s: IntelSyncSource): boolean {
  return s.status !== "up_to_date" && s.status !== "stale" && s.status !== "failed" && s.status !== "cancelled" && s.status !== "on_demand" && s.status !== "not_initialized" && s.status !== "disabled";
}

function statusTone(s: IntelSyncSource): Tone {
  if (isRunning(s)) return "active";
  switch (s.status) {
    case "up_to_date":
      return s.freshness === "approaching" ? "warn" : "ok";
    case "stale":
    case "failed":
      return "bad";
    case "on_demand":
      return "muted";
    default:
      return "warn";
  }
}

function statusLabel(s: IntelSyncSource): string {
  if (isRunning(s)) return s.stage ? `Updating: ${s.stage}` : "Updating";
  switch (s.status) {
    case "up_to_date":
      return "Up to date";
    case "stale":
      return "Stale";
    case "failed":
      return "Failed";
    case "cancelled":
      return "Cancelled";
    case "on_demand":
      return "Per assessment";
    case "not_initialized":
      return "Never synced";
    default:
      return s.status.replace(/_/g, " ");
  }
}

function toneClasses(tone: Tone) {
  switch (tone) {
    case "ok":
      return "border-low/30 bg-low-soft text-low";
    case "active":
      return "border-accent/30 bg-accent-soft text-accent";
    case "warn":
      return "border-high/30 bg-high-soft text-high";
    case "bad":
      return "border-critical/30 bg-critical-soft text-critical";
    default:
      return "border-border bg-surface-2 text-muted";
  }
}

function SourceRow({ s, onCancel }: { s: IntelSyncSource; onCancel: (id: string) => void }) {
  const running = isRunning(s);
  const pct = s.percent >= 0 ? s.percent : null;

  return (
    <li className="rounded-md border border-border px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 flex-1 truncate text-sm font-medium" title={s.description}>
          {s.name}
        </span>
        <Badge className={toneClasses(statusTone(s))}>{statusLabel(s)}</Badge>
        {running ? (
          <Button size="sm" variant="ghost" onClick={() => onCancel(s.source)} aria-label={`Cancel ${s.name} update`}>
            <X className="h-3.5 w-3.5" aria-hidden="true" /> Cancel
          </Button>
        ) : null}
      </div>

      {running ? (
        <div className="mt-2">
          {pct !== null ? (
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-2" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={`${s.name} progress`}>
              <div className="h-full rounded-full bg-accent transition-all duration-700" style={{ width: `${pct}%` }} />
            </div>
          ) : (
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-2" role="progressbar" aria-valuetext="in progress" aria-label={`${s.name} progress`}>
              <div className="h-full w-1/3 animate-pulse rounded-full bg-accent" />
            </div>
          )}
          <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-0.5 text-xs text-muted">
            {s.bytes > 0 ? <span>{formatBytes(s.bytes)} downloaded{s.expected_bytes > 0 ? ` of ${formatBytes(s.expected_bytes)}` : ""}</span> : null}
            {s.records > 0 ? (
              <span>
                {s.records.toLocaleString()} record{s.records === 1 ? "" : "s"}{s.expected_records > 0 ? ` of ${s.expected_records.toLocaleString()}` : ""} processed
              </span>
            ) : null}
            {s.started_at ? <span>started {relativeTime(s.started_at)}</span> : null}
          </div>
        </div>
      ) : null}

      <p className="mt-1 text-xs text-muted">
        {s.status === "on_demand" ? (
          <>Fetched per assessment{s.dataset_records > 0 ? ` · ${s.dataset_records.toLocaleString()} cached` : ""}</>
        ) : s.last_success ? (
          <>
            Last sync {relativeTime(s.last_success)}
            {s.dataset_records > 0 ? ` · ${s.dataset_records.toLocaleString()} records` : ""}
          </>
        ) : (
          "Never synced"
        )}
        {s.status === "failed" && s.last_error ? <span className="text-critical"> · last error: {s.last_error}</span> : null}
      </p>
    </li>
  );
}

export default function IntelligenceSync() {
  const { data, error, reload } = useAsync(() => api.intelSync());
  const { push } = useToast();
  const [history, setHistory] = useState<IntelSyncHistoryRow[] | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [histSource, setHistSource] = useState("all");
  const [histOutcome, setHistOutcome] = useState("all");
  const [historyOpen, setHistoryOpen] = useState(false);

  const running = (data?.running ?? 0) > 0;

  // Adaptive polling: 1.5s while active, 30s when idle. The interval change
  // is the only difference — no duplicated in-flight requests.
  useEffect(() => {
    const ms = running ? ACTIVE_POLL_MS : IDLE_POLL_MS;
    const timer = window.setInterval(() => reload(), ms);
    return () => window.clearInterval(timer);
  }, [running, reload]);

  const loadHistory = useCallback(async () => {
    setHistoryError(null);
    try {
      const res = await api.intelSyncHistory({
        source: histSource === "all" ? undefined : histSource,
        outcome: histOutcome === "all" ? undefined : histOutcome,
        limit: 50,
      });
      setHistory(res.items);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : "Could not load synchronization history.");
      setHistory(null);
    }
  }, [histSource, histOutcome]);

  useEffect(() => {
    if (historyOpen && history === null) void loadHistory();
  }, [historyOpen, history, loadHistory]);

  const cancel = useCallback(
    async (source: string) => {
      try {
        await api.intelSyncCancel(source);
        push("Cancellation requested");
      } catch (err) {
        push(friendlyError(err), "error");
      }
      reload();
    },
    [push, reload],
  );

  const sources = data?.sources ?? [];

  // One sentence is the whole answer: everything current, something updating,
  // or something needing attention.
  const overall = useMemo(() => {
    if (!data) return null;
    if (data.running > 0) return { tone: "active" as Tone, text: "Updating vulnerability intelligence…" };
    const needs = sources.filter((s) => s.status === "stale" || s.status === "failed" || s.status === "not_initialized").length;
    if (needs > 0) return { tone: "warn" as Tone, text: `${needs} of ${sources.length} sources need attention` };
    return { tone: "ok" as Tone, text: "All vulnerability intelligence is up to date" };
  }, [data, sources]);

  const staleNames = sources.filter((s) => s.freshness === "stale" || s.status === "failed").map((s) => s.name);

  return (
    <div className="space-y-3">
      {error ? <Banner tone="warn" title="Could not load synchronization status">{error.message}</Banner> : null}
      {data && !data.readiness.ready ? (
        <Banner tone="warn" title="Intelligence readiness needs attention">
          {data.readiness.notes.map((n) => (
            <div key={n}>{n}</div>
          ))}
        </Banner>
      ) : null}

      {overall ? (
        <p
          className={cn(
            "flex items-center gap-2 rounded-md border px-3 py-2.5 text-sm font-semibold",
            overall.tone === "ok" && "border-low/30 bg-low-soft text-low",
            overall.tone === "active" && "border-accent/30 bg-accent-soft text-accent",
            overall.tone === "warn" && "border-high/30 bg-high-soft text-high",
          )}
        >
          {overall.tone === "active" ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          ) : (
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          )}
          {overall.text}
        </p>
      ) : null}

      <ul className="space-y-2">
        {sources.map((s) => (
          <SourceRow key={s.source} s={s} onCancel={(id) => void cancel(id)} />
        ))}
      </ul>

      {staleNames.length > 0 ? (
        <p className="flex items-center gap-1.5 text-xs text-muted">
          <TriangleAlert className="h-3.5 w-3.5 text-high" aria-hidden="true" />
          Stale or failed sources mean recent vulnerabilities may be missing: {staleNames.join(", ")}.
        </p>
      ) : null}

      <div className="rounded-md border border-border">
        <button
          type="button"
          className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left text-sm font-semibold"
          aria-expanded={historyOpen}
          onClick={() => setHistoryOpen((v) => !v)}
        >
          <span>Synchronization history</span>
          <ChevronDown className={cn("h-4 w-4 transition-transform", historyOpen && "rotate-180")} aria-hidden="true" />
        </button>
        {historyOpen ? (
          <div className="border-t border-border">
            <div className="flex flex-wrap gap-2 p-3">
              <Select value={histSource} onChange={(e) => { setHistSource(e.target.value); setHistory(null); setHistoryError(null); }} aria-label="Filter history by source">
                <option value="all">All sources</option>
                {sources.map((s) => <option key={s.source} value={s.source}>{s.name}</option>)}
              </Select>
              <Select value={histOutcome} onChange={(e) => { setHistOutcome(e.target.value); setHistory(null); setHistoryError(null); }} aria-label="Filter history by outcome">
                <option value="all">All outcomes</option>
                <option value="ok">Succeeded</option>
                <option value="failed">Failed</option>
                <option value="cancelled">Cancelled</option>
              </Select>
              <Button size="sm" variant="ghost" onClick={() => void loadHistory()}><RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /></Button>
            </div>
            {historyError ? (
              <div role="alert" className="flex flex-wrap items-center gap-2 px-3 pb-3 text-xs text-critical">
                <span>Could not load synchronization history: {historyError}</span>
                <Button size="sm" variant="ghost" onClick={() => void loadHistory()}>Retry</Button>
              </div>
            ) : history === null ? (
              <p className="px-3 pb-3 text-sm text-muted">Loading synchronization history…</p>
            ) : history.length === 0 ? (
              <p className="px-3 pb-3 text-sm text-muted">No synchronization attempts match these filters.</p>
            ) : (
              <TableWrap>
                <Table caption="Intelligence synchronization history">
                  <thead>
                    <tr>
                      <Th>Source</Th>
                      <Th>Started</Th>
                      <Th>Outcome</Th>
                      <Th>Records</Th>
                      <Th>Trigger</Th>
                      <Th>Detail</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((h) => (
                      <Tr key={h.seq}>
                        <Td className="mono text-xs">{h.source}</Td>
                        <Td className="text-xs text-muted">{formatDate(h.started_at)}</Td>
                        <Td>
                          <Badge className={h.status === "ok" ? "border-low/30 bg-low-soft text-low" : h.status === "failed" ? "border-critical/30 bg-critical-soft text-critical" : "border-border bg-surface-2 text-muted"}>
                            {h.status}
                          </Badge>
                        </Td>
                        <Td className="num text-xs text-muted">
                          {h.imported > 0 || h.updated > 0 ? `${h.imported.toLocaleString()} added, ${h.updated.toLocaleString()} updated` : h.total_seen > 0 ? h.total_seen.toLocaleString() : "—"}
                        </Td>
                        <Td className="text-xs text-muted">{h.trigger || "—"}{h.actor ? ` · ${h.actor}` : ""}</Td>
                        <Td className="max-w-[20rem] truncate text-xs text-muted" title={h.detail}>{h.detail || "—"}</Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            )}
          </div>
        ) : null}
      </div>
      <p className="text-xs text-muted">
        Status refreshes automatically ({running ? "1.5s while active" : "30s when idle"}). Progress values come from the synchronization
        itself — nothing here is estimated.
      </p>
    </div>
  );
}
