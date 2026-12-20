import { useEffect, useRef, useState } from "react";
import { CheckCircle2, ExternalLink, Loader2, Plug, RefreshCw, XCircle } from "lucide-react";
import { api, type GitLabConfig, type GitLabProject, type GitLabTicket, type GitLabVerifyResult, type TicketingProviderInfo } from "../lib/api";
import { RemediationPreview } from "./RemediationPreview";
import { useAsync } from "../lib/useApi";
import { Banner } from "./ui/Feedback";
import { Button } from "./ui/Button";
import { Field, Input, Select } from "./ui/Field";
import { relativeTime } from "../lib/format";

function providerOf(ticket: GitLabTicket): string {
  return ticket.provider || "gitlab";
}

function providerLabel(provider: string): string {
  if (provider === "github") return "GitHub Issues";
  if (provider === "gitlab") return "GitLab";
  return provider;
}

function ticketNumber(t: GitLabTicket): number {
  return t.external_number || t.issue_iid || 0;
}

function ticketURL(t: GitLabTicket): string {
  return t.external_url || t.issue_url || "";
}

/**
 * Provider-neutral ticketing panel for the finding detail. The finding is the
 * evidence; the ticket is a link in the configured tracker (GitLab or GitHub).
 */
export function TicketPanel({
  findingId,
  initialTickets = [],
}: {
  findingId: string;
  initialTickets?: GitLabTicket[];
}) {
  const providers = useAsync(() => api.ticketingProviders());
  const [provider, setProvider] = useState<string>("gitlab");
  const config = useAsync(() => api.ticketingConfig(provider), [provider]);
  const [tickets, setTickets] = useState<GitLabTicket[] | null>(initialTickets.length > 0 ? initialTickets : null);
  const [composing, setComposing] = useState(false);
  const [retrying, setRetrying] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const providerItems: TicketingProviderInfo[] = providers.data?.items ?? [];
  const configured = providerItems.some((p) => p.ready || p.blocked) || Boolean(config.data?.url);

  useEffect(() => {
    if (!providers.data) return;
    const items = providers.data.items ?? [];
    const current = items.find((p) => p.id === provider);
    if (!current?.ready) {
      const next = items.find((p) => p.ready);
      if (next) setProvider(next.id);
    }
  }, [providers.data, provider]);

  const pendingTicket = (t: GitLabTicket) => t.pending || ticketNumber(t) <= 0 || !ticketURL(t);
  const known = tickets ?? [];
  const refreshed = useRef(false);
  const staleBefore = Date.now() - 10 * 60 * 1000;
  const cfg = config.data;
  const ready = Boolean(cfg?.ready);

  function replaceTicket(next: GitLabTicket) {
    setTickets((prev) => (prev ?? []).map((t) => (t.id === next.id ? next : t)));
  }

  async function refresh(ticket: GitLabTicket) {
    setError(null);
    try {
      const res = await api.refreshTicketingTicket(providerOf(ticket), ticket.id);
      replaceTicket(res.ticket);
      setMessage(`#${ticketNumber(res.ticket)} is ${res.ticket.state} in ${providerLabel(providerOf(res.ticket))}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not refresh the ticket status");
    }
  }

  async function changeState(ticket: GitLabTicket, close: boolean) {
    setError(null);
    setBusy(ticket.id);
    try {
      const res = close
        ? await api.closeTicketingTicket(providerOf(ticket), ticket.id)
        : await api.reopenTicketingTicket(providerOf(ticket), ticket.id);
      replaceTicket(res.ticket);
      setMessage(`Ticket #${ticketNumber(res.ticket)} ${close ? "closed" : "reopened"}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update the ticket");
    } finally {
      setBusy(null);
    }
  }

  async function recover(ticket: GitLabTicket) {
    setError(null);
    setRetrying(ticket.id);
    try {
      const p = providerOf(ticket);
      const res = await api.createTicketingTicket(p, {
        finding_id: findingId,
        project_id: p === "gitlab" ? ticket.project_id || undefined : undefined,
        repository: p === "github" ? ticket.target_id || undefined : undefined,
      });
      setTickets((prev) =>
        (prev ?? []).map((t) =>
          t.id === res.ticket.id || (t.finding_key === res.ticket.finding_key && t.target_id === res.ticket.target_id)
            ? res.ticket
            : t,
        ),
      );
      setMessage(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not check the tracker for the ticket");
    } finally {
      setRetrying(null);
    }
  }

  const refreshable = known.filter((t) => !pendingTicket(t));
  const stale = refreshable.some((t) => !t.last_synced_at || new Date(t.last_synced_at).getTime() < staleBefore);
  if (!refreshed.current && stale) {
    refreshed.current = true;
    const first = refreshable.find((t) => !t.last_synced_at || new Date(t.last_synced_at).getTime() < staleBefore) ?? refreshable[0];
    if (first) {
      api
        .refreshTicketingTicket(providerOf(first), first.id)
        .then((res) => {
          if (res?.ticket) replaceTicket(res.ticket);
        })
        .catch(() => {
          // Background refresh failures are visible via Refresh status.
        });
    }
  }

  if (providers.loading && !providers.data && known.length === 0) return null;
  if (!configured && known.length === 0) return null;

  if (known.length > 0) {
    return (
      <Section>
        <div className="space-y-2">
          {known.map((t) => {
            const pending = pendingTicket(t);
            const providerName = providerOf(t);
            const stateClosed = t.state === "closed";
            return (
              <div key={t.id} className={`rounded-md border p-3 ${pending ? "border-high/30 bg-high-soft" : "border-border bg-surface-2"}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{pending ? "Ticket pending" : `Ticket #${ticketNumber(t)}`}</span>
                  <span className="rounded border border-border bg-surface px-1.5 py-0.5 text-xs text-muted">{providerLabel(providerName)}</span>
                  <span
                    className={`rounded border px-1.5 py-0.5 text-xs ${
                      pending
                        ? "border-high/30 bg-surface text-high"
                        : stateClosed
                          ? "border-border bg-surface text-muted"
                          : "border-low/30 bg-low-soft text-low"
                    }`}
                  >
                    {pending ? "Pending" : stateClosed ? "Closed" : "Open"}
                  </span>
                  {t.assignee ? <span className="text-xs text-muted">Assigned to {t.assignee}</span> : null}
                  {t.remediation_status ? (
                    <span className="text-xs text-muted">remediation: {t.remediation_status.replace(/_/g, " ")}</span>
                  ) : null}
                  <span className="ml-auto text-xs text-subtle">
                    {t.last_synced_at ? `checked ${relativeTime(t.last_synced_at)}` : "not checked yet"}
                  </span>
                </div>
                <p className="mt-1 text-xs text-muted">{t.title}</p>
                {t.sync_error ? <p className="mt-1 text-xs text-critical">Last synchronization error: {t.sync_error}</p> : null}
                {pending ? (
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <p className="text-xs text-muted">
                      {t.note || "The tracker did not confirm the issue yet. Retry to search the tracker for it before creating another."}
                    </p>
                    <Button size="sm" variant="ghost" onClick={() => recover(t)} disabled={retrying === t.id}>
                      {retrying === t.id ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {retrying === t.id ? "Checking tracker…" : "Check tracker and retry"}
                    </Button>
                  </div>
                ) : (
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <a
                      href={ticketURL(t)}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-xs text-accent underline underline-offset-2"
                    >
                      View ticket #{ticketNumber(t)} <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                    <Button size="sm" variant="ghost" onClick={() => refresh(t)}>
                      <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                      Refresh status
                    </Button>
                    <Button size="sm" variant="ghost" disabled={busy === t.id} onClick={() => changeState(t, !stateClosed)}>
                      {busy === t.id ? "Updating…" : stateClosed ? "Reopen ticket" : "Close ticket"}
                    </Button>
                  </div>
                )}
                <p className="mt-2 text-xs text-muted">
                  A closed ticket is not proof of a fix: this finding is resolved only when a later scan stops reporting it.
                </p>
              </div>
            );
          })}
        </div>
        {message ? <p className="mt-2 text-xs text-muted">{message}</p> : null}
        {error ? <p className="mt-2 text-xs text-critical">{error}</p> : null}
      </Section>
    );
  }

  return (
    <Section>
      {!composing ? (
        <div className="flex flex-wrap items-center gap-2">
          {providerItems.length > 1 ? (
            <label className="flex items-center gap-1.5 text-xs text-muted">
              Provider
              <Select aria-label="Ticketing provider" value={provider} onChange={(e) => setProvider(e.target.value)}>
                {providerItems.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            </label>
          ) : null}
          <Button variant="primary" size="sm" onClick={() => setComposing(true)} disabled={!ready}>
            <Plug className="h-4 w-4" aria-hidden="true" />
            Create Ticket
          </Button>
          <p className="text-xs text-muted">
            {ready
              ? `Previews the ticket, then creates it in ${providerLabel(provider)}.`
              : cfg?.blocked || "Ticketing is not configured yet. Configure a provider in Settings → Integrations."}
          </p>
        </div>
      ) : (
        <TicketComposer
          findingId={findingId}
          provider={provider}
          config={cfg!}
          onCancel={() => setComposing(false)}
          onCreated={(ticket, serverMessage) => {
            setTickets([ticket]);
            setComposing(false);
            setMessage(serverMessage);
          }}
        />
      )}
      {error ? <p className="mt-2 text-xs text-critical">{error}</p> : null}
    </Section>
  );
}

function TicketComposer({
  findingId,
  provider,
  config,
  onCancel,
  onCreated,
}: {
  findingId: string;
  provider: string;
  config: GitLabConfig;
  onCancel: () => void;
  onCreated: (ticket: GitLabTicket, serverMessage: string) => void;
}) {
  const preview = useAsync(() => api.ticketingPreview(provider, findingId), [provider, findingId]);
  const projects = useAsync(() => api.ticketingProjects(provider), [provider]);
  const users = useAsync(() => api.ticketingUsers(provider), [provider]);
  const [title, setTitle] = useState<string | null>(null);
  const [description, setDescription] = useState<string | null>(null);
  const [targetID, setTargetID] = useState<string>(provider === "github" ? config.repository ?? "" : String(config.project_id || ""));
  const [assignee, setAssignee] = useState<string>("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ ticket: GitLabTicket; message: string } | null>(null);

  useEffect(() => {
    if (targetID) return;
    if (provider === "github" && preview.data?.repository) setTargetID(preview.data.repository);
    if (provider === "gitlab" && preview.data?.project_id) setTargetID(String(preview.data.project_id));
  }, [provider, preview.data, targetID]);

  const projectOptions: GitLabProject[] = projects.data?.items ?? [];
  const userOptions = users.data?.items ?? [];
  const effectiveTitle = title ?? preview.data?.title ?? "";
  const effectiveDescription = description ?? preview.data?.description ?? "";

  async function submit() {
    setSaving(true);
    setError(null);
    try {
      const selectedUser = userOptions.find((u) => u.username === assignee);
      const res = await api.createTicketingTicket(provider, {
        finding_id: findingId,
        project_id: provider === "gitlab" ? Number(targetID) || undefined : undefined,
        repository: provider === "github" ? targetID : undefined,
        target_id: provider === "github" ? targetID : undefined,
        title: effectiveTitle,
        description: effectiveDescription,
        assignee_id: provider === "gitlab" ? selectedUser?.id : undefined,
        assignee: provider === "github" ? assignee || undefined : undefined,
      });
      setResult({ ticket: res.ticket, message: res.message });
      onCreated(res.ticket, res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create the ticket");
    } finally {
      setSaving(false);
    }
  }

  if (result) {
    return (
      <div className="space-y-2 rounded-md border border-low/30 bg-low-soft p-3">
        <p className="flex items-center gap-2 text-sm font-medium text-low">
          <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
          {result.message}
        </p>
        <a
          href={ticketURL(result.ticket)}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 text-sm text-accent underline underline-offset-2"
        >
          View ticket #{ticketNumber(result.ticket)} <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
        </a>
      </div>
    );
  }

  return (
    <div className="space-y-3 rounded-md border border-border bg-surface-2 p-3">
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-sm font-semibold">Ticket preview</h4>
        <span className="text-xs text-subtle">{providerLabel(provider)} · {config.url}</span>
      </div>

      {preview.error ? <Banner tone="danger" title="Could not build the ticket">{preview.error.message}</Banner> : null}

      <Field label="Title" htmlFor="ticket-title">
        <Input id="ticket-title" value={effectiveTitle} onChange={(e) => setTitle(e.target.value)} />
      </Field>

      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={provider === "github" ? "Repository" : "Project"} htmlFor="ticket-target">
          <Select id="ticket-target" value={targetID} onChange={(e) => setTargetID(e.target.value)}>
            {!targetID ? <option value="">Select a destination</option> : null}
            {targetID && !projectOptions.some((p) => (provider === "github" ? p.path_with_namespace : String(p.id)) === targetID) ? (
              <option value={targetID}>{targetID}</option>
            ) : null}
            {projectOptions.map((p) => {
              const value = provider === "github" ? p.path_with_namespace : String(p.id);
              return (
                <option key={p.id} value={value}>
                  {p.path_with_namespace}
                </option>
              );
            })}
          </Select>
        </Field>
        <Field label="Assignee (optional)" htmlFor="ticket-assignee">
          <Select id="ticket-assignee" value={assignee} onChange={(e) => setAssignee(e.target.value)}>
            <option value="">Nobody</option>
            {userOptions.map((u) => (
              <option key={`${u.id}-${u.username}`} value={u.username}>
                {u.name} (@{u.username})
              </option>
            ))}
          </Select>
        </Field>
      </div>

      {preview.data ? (
        <p className="text-xs text-muted">
          Labels: <span className="mono">{preview.data.label_field}</span>
        </p>
      ) : null}

      {preview.data?.plan ? <RemediationPreview plan={preview.data.plan} /> : null}

      <details className="rounded-md border border-border bg-surface p-2">
        <summary className="cursor-pointer text-xs font-medium text-muted">
          Advanced: edit the Markdown that will be posted
        </summary>
        <p className="mt-1 text-xs text-subtle">
          The preview above is rendered from the same plan. Editing here replaces the body exactly as typed.
        </p>
        <textarea
          id="ticket-description"
          aria-label="Issue description markdown"
          value={effectiveDescription}
          onChange={(e) => setDescription(e.target.value)}
          rows={14}
          spellCheck={false}
          className="mono mt-2 w-full rounded-md border border-border bg-surface-2 px-2.5 py-2 text-xs leading-relaxed text-fg"
        />
      </details>

      {error ? (
        <Banner tone="danger" title="The ticketing provider did not accept the ticket">
          {error}
        </Banner>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" size="sm" onClick={submit} disabled={saving || !effectiveTitle.trim() || !targetID}>
          {saving ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Plug className="h-4 w-4" aria-hidden="true" />}
          {saving ? "Creating…" : "Create Ticket"}
        </Button>
        <Button variant="ghost" size="sm" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
        <p className="text-xs text-muted">
          The finding is stored as evidence; the ticket is a link to it. Creating twice reuses the first issue.
        </p>
      </div>
    </div>
  );
}

/** Connection test summary: one line per check, no fake green tick. */
export function ProviderChecks({ result }: { result: GitLabVerifyResult }) {
  return (
    <div className="space-y-1.5">
      {result.checks.map((c) => (
        <p key={c.name} className="flex items-start gap-2 text-xs">
          {c.ok && !c.warning ? (
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-low" aria-hidden="true" />
          ) : c.ok ? (
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-high" aria-hidden="true" />
          ) : (
            <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-critical" aria-hidden="true" />
          )}
          <span>
            <span className="font-medium">{c.name}</span>
            {c.detail ? <span className="text-muted"> — {c.detail}</span> : null}
          </span>
        </p>
      ))}
    </div>
  );
}

function Section({ children }: { children: React.ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Ticketing</h3>
      {children}
    </section>
  );
}
