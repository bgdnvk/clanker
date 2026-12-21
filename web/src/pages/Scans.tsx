import { Radar } from "lucide-react";
import { useEffect } from "react";
import Reports from "./Reports";
import { api } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { useToast } from "../components/ui/Toast";
import { navigate } from "../lib/router";
import { useUrlState } from "../lib/useUrlState";
import { formatDate, relativeTime } from "../lib/format";
import { stageLabel } from "../lib/stages";
import { friendlyError } from "../lib/api";
import { PageHeader } from "../components/PageHeader";
import { Card, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";

const statusTone: Record<string, string> = {
  completed: "border-low/30 bg-low-soft text-low",
  running: "border-accent/30 bg-accent-soft text-accent",
  queued: "border-border bg-surface-2 text-muted",
  failed: "border-critical/30 bg-critical-soft text-critical",
  canceled: "border-high/30 bg-high-soft text-high",
};

export default function Scans({ initialTab = "activity" }: { initialTab?: "activity" | "reports" }) {
  const { data, error, loading, reload } = useAsync(() => api.scans());
  const { push } = useToast();
  const [params, updateParams] = useUrlState();
  const tabParam = params.get("tab");
  const tab: "activity" | "reports" = tabParam === "reports" ? "reports" : tabParam === "activity" ? "activity" : initialTab;
  const activeJobs = (data?.jobs ?? []).some((j) => j.status === "running" || j.status === "queued");
  // Poll while work is in progress so progress, stage and terminal status do
  // not go stale, and stop automatically once nothing is running.
  useEffect(() => {
    if (!data || (data.active === 0 && !activeJobs)) return;
    const timer = window.setInterval(() => reload(), 1200);
    return () => window.clearInterval(timer);
  }, [data, activeJobs, reload]);
  async function cancelJob(id: string) {
    try {
      await api.cancelScan(id);
      push("Scan cancellation requested");
      reload();
    } catch (err) {
      push(friendlyError(err, "Could not cancel the scan"), "error");
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Scans"
        description="Start an assessment, follow its progress, and open what it produced."
        help={`A scan reads the software installed on a system, then compares what it finds against vulnerability information. Nothing is changed on the system being scanned. Results are kept as reports, so you can compare what changed between two scans.`}
        actions={
          <Button variant="primary" onClick={() => navigate("/scans/new")}>
            <Radar className="h-4 w-4" aria-hidden="true" /> New scan
          </Button>
        }
      />

      <div className="flex gap-1 border-b border-border" role="tablist" aria-label="Scan views">
        {[
          ["activity", "Activity"],
          ["reports", "Reports and exports"],
        ].map(([value, label]) => (
          <button
            key={value}
            id={`scans-tab-${value}`}
            role="tab"
            aria-controls={`scans-panel-${value}`}
            aria-selected={tab === value}
            onClick={() => updateParams({ tab: value === initialTab && value === "activity" ? null : value })}
            className={`-mb-px border-b-2 px-3 py-2 text-sm ${
              tab === value ? "border-accent font-medium text-accent" : "border-transparent text-muted hover:text-fg"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {loading && !data ? <LoadingBlock label="Loading scans" /> : null}
      {error ? <ErrorState message={error.message} onRetry={reload} /> : null}

      {tab === "reports" ? (
        <div id="scans-panel-reports" role="tabpanel" aria-labelledby="scans-tab-reports" tabIndex={0}>
          <Reports embedded />
        </div>
      ) : null}

      {tab === "activity" && data ? (
        <div id="scans-panel-activity" role="tabpanel" aria-labelledby="scans-tab-activity" tabIndex={0}>
          <Card>
            <CardHeader
              title="Recent jobs"
              description="Assessments started from the dashboard or requested on enrolled endpoints. Progress is reported by the scanner or agent."
              actions={data.active > 0 ? <Badge className="border-accent/30 bg-accent-soft text-accent">{data.active} running</Badge> : null}
            />
            {(data.jobs ?? []).length === 0 ? (
              <EmptyState
                title="No scan jobs yet"
                description="Assessments from the CLI or earlier versions still appear below in the report history."
                action={
                  <Button variant="primary" onClick={() => navigate("/scans/new")}>
                    Start a scan
                  </Button>
                }
              />
            ) : (
              <TableWrap>
                <Table caption="Scan jobs">
                  <thead>
                    <tr>
                      <Th>Job</Th>
                      <Th>Status</Th>
                      <Th>Stage</Th>
                      <Th>Started</Th>
                      <Th />
                    </tr>
                  </thead>
                  <tbody>
                    {(data.jobs ?? []).map((j) => (
                      <Tr key={j.id}>
                        <Td>
                          <span className="mono text-xs">{j.id}</span>
                          <div className="text-xs text-muted">{j.kind}</div>
                        </Td>
                        <Td>
                          <Badge className={statusTone[j.status] ?? ""}>{j.status}</Badge>
                          {j.error ? <div className="mt-1 max-w-sm text-xs text-critical">{j.error}</div> : null}
                        </Td>
                        <Td className="text-xs text-muted">
                          {stageLabel(j.stage)}
                          {j.stage_detail ? <div>{j.stage_detail}</div> : null}
                          {j.status === "running" ? (
                            <div className="mt-1 h-1.5 w-32 overflow-hidden rounded-full bg-surface-3">
                              <div className="h-full bg-accent" style={{ width: `${j.percent}%` }} />
                            </div>
                          ) : null}
                        </Td>
                        <Td className="text-xs" title={formatDate(j.started_at)}>
                          {relativeTime(j.started_at)}
                        </Td>
                        <Td className="text-right">
                          <div className="flex flex-wrap justify-end gap-1">
                            {j.report_id ? (
                              <Button size="sm" variant="ghost" onClick={() => navigate(`/reports/${encodeURIComponent(j.report_id!)}`)}>
                                {j.status === "failed" ? "Open incomplete report" : "Open report"}
                              </Button>
                            ) : null}
                            {(j.status === "running" || j.status === "queued") ? (
                              <Button size="sm" variant="ghost" onClick={() => void cancelJob(j.id)}>
                                Cancel
                              </Button>
                            ) : null}
                          </div>
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            )}
          </Card>

          <Card>
            <CardHeader
              title="Assessment history"
              description={data.runs_truncated ? `Showing the newest ${data.runs_limit ?? 50} assessments; older history remains stored.` : "Stored reports on this host"}
            />
            {(data.runs ?? []).length === 0 ? (
              <EmptyState title="No assessments yet" description="Run your first scan to create a baseline." />
            ) : (
              <TableWrap>
                <Table caption="Assessment history">
                  <thead>
                    <tr>
                      <Th>Report</Th>
                      <Th>Host</Th>
                      <Th className="text-right">Findings</Th>
                      <Th className="text-right">Actionable</Th>
                      <Th className="text-right">KEV</Th>
                      <Th>Finished</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.runs ?? []).map((r) => (
                      <Tr key={r.id}>
                        <Td>
                          <button
                            type="button"
                            className="mono text-xs text-accent underline underline-offset-2"
                            onClick={() => navigate(`/reports/${encodeURIComponent(r.id)}`)}
                          >
                            {r.id}
                          </button>
                          {r.complete !== true && (
                            <div className="text-xs text-muted">
                              {r.complete === false ? "Incomplete" : "Coverage unknown"}
                              {r.incomplete_reasons?.length ? " · " + r.incomplete_reasons.join(", ") : ""}
                            </div>
                          )}
                        </Td>
                        <Td className="mono text-xs">{r.host}</Td>
                        <Td className="num text-right">{r.findings}</Td>
                        <Td className="num text-right font-medium">{r.actionable}</Td>
                        <Td className="num text-right">{r.kev_count}</Td>
                        <Td className="text-xs" title={formatDate(r.finished_at)}>
                          {relativeTime(r.finished_at)}
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            )}
          </Card>
        </div>
      ) : null}
    </div>
  );
}
