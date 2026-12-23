import { useRef, useState } from "react";
import { api, type EnrolledAgent } from "../lib/api";
import { formatDate, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { CopyButton } from "../components/ui/CopyButton";
import { Banner, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { DetailRow } from "../components/ui/DetailRow";
import { ToggleRow } from "../components/ui/ToggleRow";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { useToast } from "../components/ui/Toast";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";

export default function Fleet() {
  const { data, error, loading, reload } = useAsync(() => api.agents());
  const access = useAsync(() => api.accessMe());
  const can = access.data?.permissions ?? { read: true, write: false, admin: false };
  const canWrite = Boolean(can.write);
  const canAdmin = Boolean(can.admin);
  const { push } = useToast();
  // The enrollment token can be copied from here instead of re-running enroll.
  const enrollRef = useRef<HTMLElement | null>(null);
  // Default: install so the endpoint stays reachable. An installer that scans once
  // and exits leaves the endpoint offline the moment it returns.
  const [keepAvailable, setKeepAvailable] = useState(true);
  // A freshly minted single-use token: shown once with its commands and expiry.
  const [minted, setMinted] = useState<{ token: string; expires: string; warning?: string; commands: Record<string, string>; oneoff: Record<string, string> } | null>(null);
  const [minting, setMinting] = useState(false);
  const [confirmAgent, setConfirmAgent] = useState<{ action: "revoke" | "remove"; agent: EnrolledAgent } | null>(null);
  const wantWatch = keepAvailable && Boolean(data?.install.keeps_available);
  // The template (with an <enroll-token> placeholder) is always available; minting a
  // token replaces the placeholder with a real one.
  const commands = minted ? (wantWatch ? minted.commands : minted.oneoff) : wantWatch ? data?.install.commands : data?.install.oneoff_commands ?? data?.install.commands;

  const header = (
    <PageHeader
      title="Fleet"
      description="Enrolled endpoint agents, their live activity, and the commands that bring a new endpoint online."
      help={`An endpoint agent inspects the machine it runs on and sends findings and status here. The agent connects out to the server, so no inbound connection is opened to the endpoint. The server cannot run arbitrary commands on an endpoint; it can only ask it to scan.`}
    />
  );
  if (loading && !data) {
    return (
      <div>
        {header}
        <LoadingBlock label="Loading fleet" />
      </div>
    );
  }
  if (error) {
    return (
      <div>
        {header}
        <ErrorState message={error.message} onRetry={reload} />
      </div>
    );
  }
  if (!data) return header;

  return (
    <div>
      {header}
      <div className="space-y-3">
      <Card>
        <CardHeader
          title="This endpoint"
          description="The server host's own agent-equivalent inventory path"
        />
        <CardBody className="grid grid-cols-1 gap-2 text-sm sm:grid-cols-2">
          <DetailRow label="Hostname" value={data.local.host} />
          <DetailRow label="Agent version" value={data.local.version} />
          <DetailRow label="Platform" value={data.local.platform} />
          <DetailRow label="Last scan" value={data.local.last_scan ? formatDate(data.local.last_scan) : "Never"} />
          <DetailRow label="Cache" value={<span className="mono text-xs">{data.local.cache_path}</span>} />
          <DetailRow label="Installation" value={<Badge className="border-low/30 bg-low-soft text-low">installed</Badge>} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader
          title="Install the agent on other endpoints"
          description="The command enrolls the endpoint here, scans it once, reports the findings and installs a background service so it stays reachable. Installers verify a published SHA-256 first."
          actions={
            canAdmin ? (
              <Button
                variant="primary"
                size="sm"
                disabled={minting}
                onClick={async () => {
                  setMinting(true);
                  try {
                    const res = await api.mintEnrollToken();
                    setMinted({
                      token: res.enroll_token,
                      expires: res.expires_at,
                      warning: res.history_warning,
                      commands: res.commands,
                      oneoff: res.oneoff_commands,
                    });
                    push("Enrollment token created — it works once and expires");
                  } catch (err) {
                    push(err instanceof Error ? err.message : "Could not create an enrollment token");
                  } finally {
                    setMinting(false);
                  }
                }}
              >
                New enrollment token
              </Button>
            ) : undefined
          }
        />
        <CardBody className="space-y-3">
          {data.install.published ? (
            <>
              <p className="text-xs text-muted">
                Installs agent version <span className="mono text-fg">{data.install.version}</span>
                {data.install.base_url ? (
                  <span className="ml-2">from <span className="mono">{data.install.base_url.replace(/\/$/, "")}</span></span>
                ) : null}
              </p>
              {!canAdmin ? (
                <p className="text-xs text-muted">Creating enrollment tokens requires the administrator role.</p>
              ) : null}
              {data.install.keeps_available ? (
                <ToggleRow
                  id="keep-available"
                  checked={keepAvailable}
                  onChange={setKeepAvailable}
                  label="Keep this endpoint available"
                  hint={
                    keepAvailable
                      ? "The installer adds a background service, so the dashboard can scan this endpoint at any time."
                      : "Adds --no-service: enrolls and scans once, then exits. The endpoint shows offline until you start the service yourself."
                  }
                />
              ) : null}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <InstallCommand title="Linux" command={commands?.linux ?? ""} />
                <InstallCommand title="macOS" command={commands?.macos ?? ""} />
                <InstallCommand title="Windows (PowerShell)" command={commands?.windows ?? ""} />
              </div>
              {minted ? null : (
                <p className="text-xs text-muted">
                  {canAdmin ? (
                    <>
                      The command above shows <span className="mono">&lt;enroll-token&gt;</span> until you create a token:
                      enrollment tokens are single use and expire after 24 hours. Choose{" "}
                      <span className="font-medium">New enrollment token</span> and the placeholder is replaced with a
                      working token here.
                    </>
                  ) : (
                    <>
                      The command above shows <span className="mono">&lt;enroll-token&gt;</span> until an administrator
                      creates a token: enrollment tokens are single use and expire after 24 hours.
                    </>
                  )}
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
            {minted ? (
              <>
                <span>Enrollment token (expires {new Date(minted.expires).toLocaleString()}):</span>
                <span ref={enrollRef} className="mono break-all text-fg">
                  {minted.token}
                </span>
                <CopyButton value={minted.token} label="Copy enrollment token" selectRef={enrollRef} />
                <span className="w-full text-subtle">
                  Single use: it is consumed by the next successful enrollment, and expired or used tokens are refused.
                  Create another one for each additional endpoint.{" "}
                  {minted.warning ??
                    "The install command embeds this token, so shell history or copied commands can retain it — create a fresh token if that matters."}
                </span>
              </>
            ) : (
              <span className="w-full text-subtle">
                No token is active. Tokens are created on demand, expire after 24 hours and work once.
              </span>
            )}
              </div>
            </>
          ) : (
            <>
              <Banner tone="warn" title="No agent artifacts have been published yet">
                Install commands are intentionally not shown: a copy-paste command pointing at a non-existent release
                would fail and would train administrators to ignore verification errors. Publish the artifacts once, then
                the real commands appear here.
              </Banner>
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Build and publish</p>
                <ol className="list-decimal space-y-1 pl-5 text-sm">
                  {(data.install.build_steps ?? []).map((step) => (
                    <li key={step} className="mono text-xs">{step}</li>
                  ))}
                </ol>
              </div>
            </>
          )}
          <p className="text-xs text-muted">{data.managed_note}</p>
        </CardBody>
      </Card>

      <Card>
        <CardHeader
          title="Enrolled endpoints"
          description="Agents that hold a per-agent token for this server, and what they are doing."
        />
        {(data.fleet?.enrolled ?? []).length === 0 ? (
          <CardBody>
            <p className="text-sm text-muted">
              No endpoints enrolled yet. Paste an install command above on the endpoint you want to assess; it enrolls,
              scans and reports back on its own.
            </p>
          </CardBody>
        ) : (
          <TableWrap>
            <Table caption="Enrolled endpoints">
              <thead>
                <tr>
                  <Th>Host</Th>
                  <Th>Agent</Th>
                  <Th>Status</Th>
                  <Th>Activity</Th>
                  <Th>Last seen</Th>
                  <Th className="text-right">Findings</Th>
                  <Th>Version</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {(data.fleet?.enrolled ?? []).map((agent) => (
                  <tr key={agent.id}>
                    <Td>
                      <span className="mono text-xs">{agent.host}</span>
                      {agent.os ? <span className="block text-xs text-subtle">{agent.os}</span> : null}
                    </Td>
                    <Td className="mono text-xs">{agent.id}</Td>
                    <Td>{agentStatus(agent)}</Td>
                    <Td>
                      <span className="text-xs text-muted">
                        {agent.revoked
                          ? "removed by operator"
                          : agent.state === "scanning" || agent.state === "reporting"
                            ? [agent.phase, `${agent.percent}%`].filter(Boolean).join(" · ")
                            : agent.watching
                              ? "watching for work"
                              : agent.message || agent.state}
                      </span>
                    </Td>
                    <Td>
                      <span className="text-xs text-muted">{agent.last_seen ? relativeSeconds(agent.seconds_since_seen) : "never"}</span>
                    </Td>
                    <Td className="text-right mono text-xs">{agent.findings}</Td>
                    <Td className="mono text-xs">{agent.version || "—"}</Td>
                    <Td className="text-right">
                      {canWrite && agent.task?.status === "queued" ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={async () => {
                            try {
                              if (!agent.task?.id) return;
                              await api.cancelAgentScan(agent.id, agent.task.id);
                              push(`Queued scan for ${agent.host} cancelled`);
                              reload();
                            } catch (err) {
                              push(err instanceof Error ? err.message : "Could not cancel the request");
                            }
                          }}
                        >
                          Cancel request
                        </Button>
                      ) : null}
                      {canWrite ? (
                        agent.revoked ? (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setConfirmAgent({ action: "remove", agent })}
                          >
                            Remove
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setConfirmAgent({ action: "revoke", agent })}
                          >
                            Revoke
                          </Button>
                        )
                      ) : null}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
        <CardBody className="pt-0">
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Endpoints reporting assessments" description="Hosts with a stored report in this cache" />
        {(data.endpoints ?? []).length === 0 ? (
          <CardBody>
            <p className="text-sm text-muted">No endpoint assessments yet.</p>
          </CardBody>
        ) : (
          <TableWrap>
            <Table caption="Known endpoints">
              <thead>
                <tr>
                  <Th>Host</Th>
                  <Th>Operating system</Th>
                  <Th>Agent version</Th>
                  <Th>Last scan</Th>
                  <Th className="text-right">Findings</Th>
                </tr>
              </thead>
              <tbody>
                {(data.endpoints ?? []).map((e) => (
                  <Tr key={e.host}>
                    <Td className="mono text-xs">{e.host}</Td>
                    <Td>{e.os} {e.os_version}</Td>
                    <Td className="mono text-xs">{e.agent_version}</Td>
                    <Td className="text-xs" title={formatDate(e.last_scan)}>{relativeTime(e.last_scan)}</Td>
                    <Td className="num text-right">{e.findings}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>
      {canWrite ? (
        <ConfirmDialog
          open={confirmAgent !== null}
          onOpenChange={(open) => {
            if (!open) setConfirmAgent(null);
          }}
          title={
            confirmAgent?.action === "remove"
              ? `Remove endpoint ${confirmAgent.agent.host}?`
              : confirmAgent
                ? `Revoke endpoint ${confirmAgent.agent.host}?`
                : "Confirm endpoint action"
          }
          description={
            confirmAgent?.action === "remove"
              ? "This deletes the revoked endpoint record and its activity history. Stored reports stay attributed to the host."
              : "Revocation invalidates this endpoint's agent credential immediately. The endpoint must be enrolled again with a new token."
          }
          confirmLabel={confirmAgent?.action === "remove" ? "Remove endpoint" : "Revoke endpoint"}
          onConfirm={async () => {
            if (!confirmAgent) return;
            try {
              if (confirmAgent.action === "remove") {
                await api.removeAgent(confirmAgent.agent.id);
                push(`${confirmAgent.agent.host} removed`);
              } else {
                await api.revokeAgent(confirmAgent.agent.id);
                push(`${confirmAgent.agent.host} revoked`);
              }
              reload();
            } catch (err) {
              push(err instanceof Error ? err.message : "Could not update the endpoint", "error");
            }
          }}
        />
      ) : null}
      </div>
    </div>
  );
}

function InstallCommand({ title, command }: { title: string; command: string }) {
  // "manual" means every clipboard path failed; the text is selected instead so
  // the operator finishes with Ctrl+C instead of wondering why nothing happened.
  const [outcome, setOutcome] = useState<"copied" | "manual" | null>(null);
  const codeRef = useRef<HTMLElement | null>(null);

  return (
    <div className="rounded-md border border-border">
      <div className="flex items-center justify-between border-b border-border px-3 py-2">
        <span className="text-xs font-semibold">{title}</span>
        <CopyButton
          value={command}
          label={`Copy ${title} install command`}
          selectRef={codeRef}
          onOutcome={setOutcome}
        />
      </div>
      {/* The global `pre` rule supplies the gray panel; flush inside the card so
          there is one border, not two. */}
      <pre className="scroll-x m-0 rounded-none border-0 border-t border-border p-3 text-[0.6875rem] leading-relaxed">
        <code ref={codeRef}>{command}</code>
      </pre>
      <p role="status" aria-live="polite" className="px-3 pb-2 text-xs text-muted">
        {outcome === "copied" ? "Copied to the clipboard." : null}
        {outcome === "manual"
          ? "This browser blocks clipboard access over plain HTTP. The command is selected — press Ctrl+C (⌘C)."
          : null}
      </p>
    </div>
  );
}

/**
 * agentStatus is the one thing an operator scans for: is this endpoint reporting,
 * and if not, why. Revoked and stalled agents are visually distinct from healthy
 * ones rather than all rendering the same grey badge.
 */
function agentStatus(agent: EnrolledAgent) {
  if (agent.revoked) return <Badge className="border-critical/30 bg-critical-soft text-critical">revoked</Badge>;
  if (agent.state === "error")
    return <Badge className="border-critical/30 bg-critical-soft text-critical">error</Badge>;
  if (agent.state === "scanning" || agent.state === "reporting")
    return <Badge className="border-accent/40 bg-accent-soft text-accent">{agent.state}</Badge>;
  // "Online" means reachable: the agent is holding a request and can be asked to
  // scan right now. An endpoint with no watcher is unreachable and says so.
  if (agent.online) return <Badge className="border-low/30 bg-low-soft text-low">online</Badge>;
  // Offline is honest but unhelpful on its own: the common cause is a scan-only install where
  // nobody is running the watcher, and that is fixable in one command.
  return (
    <span
      className="inline-flex"
      title="Not reachable: the agent is not holding a watch request. Start it with `clanker-guard-agent watch`, or reinstall the service so it starts at logon."
    >
      <Badge className="border-border bg-surface-2 text-muted">offline</Badge>
    </span>
  );
}

/** relativeSeconds renders the server's seconds_since_seen without clock math in the browser. */
function relativeSeconds(seconds?: number): string {
  if (seconds === undefined || Number.isNaN(seconds)) return "unknown";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}
