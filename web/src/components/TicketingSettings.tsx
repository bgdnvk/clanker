import { useEffect, useState } from "react";
import { CheckCircle2, Loader2, Plug, RefreshCw, Save } from "lucide-react";
import { api, type GitLabProject, type GitLabVerifyResult } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Banner } from "./ui/Feedback";
import { Button } from "./ui/Button";
import { Field, Input, Select } from "./ui/Field";
import { Switch } from "./ui/Switch";
import { ProviderChecks } from "./TicketPanel";
import { formatDate } from "../lib/format";

const PROVIDERS = [
  { id: "gitlab", label: "GitLab" },
  { id: "github", label: "GitHub Issues" },
] as const;

/**
 * Settings → Integrations → Ticketing. One provider-neutral form serves every
 * configured tracker; credentials remain write-only and are never returned.
 */
export function TicketingSettings({ initialProvider = "gitlab" }: { initialProvider?: string } = {}) {
  const [provider, setProvider] = useState(initialProvider);
  const config = useAsync(() => api.ticketingConfig(provider), [provider]);
  const [enabled, setEnabled] = useState(false);
  const [url, setURL] = useState("");
  const [allowHTTP, setAllowHTTP] = useState(false);
  const [token, setToken] = useState("");
  const [targetID, setTargetID] = useState("");
  const [labels, setLabels] = useState("");
  const [assignee, setAssignee] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<GitLabVerifyResult | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [projects, setProjects] = useState<GitLabProject[] | null>(null);
  const [loadingProjects, setLoadingProjects] = useState(false);

  const isGitHub = provider === "github";
  const stored = config.data;
  useEffect(() => {
    if (!stored) return;
    setEnabled(stored.enabled);
    setURL(stored.url ?? "");
    setAllowHTTP(stored.allow_insecure_http);
    setTargetID(isGitHub ? stored.repository ?? "" : String(stored.project_id || ""));
    setLabels((stored.labels ?? []).join(", "));
    setAssignee(stored.assignee ?? "");
  }, [stored, isGitHub]);

  async function save() {
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      const body: Parameters<typeof api.saveTicketing>[1] = {
        enabled,
        url: url.trim(),
        allow_insecure_http: allowHTTP,
        labels: labels.split(",").map((l) => l.trim()).filter(Boolean),
        assignee: assignee.trim(),
      };
      if (isGitHub) body.repository = targetID.trim();
      else body.project_id = Number(targetID) || 0;
      if (token.trim() !== "") body.token = token.trim();
      const next = await api.saveTicketing(provider, body);
      setToken("");
      setMessage(next.ready ? "Saved. Ticketing is ready." : `Saved, but not ready: ${next.blocked}`);
      config.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Could not save the ${isGitHub ? "GitHub" : "GitLab"} configuration`);
    } finally {
      setSaving(false);
    }
  }

  async function test() {
    setTesting(true);
    setError(null);
    setResult(null);
    try {
      const body: Parameters<typeof api.testTicketing>[1] = { allow_insecure_http: allowHTTP };
      if (url.trim() !== "") body.url = url.trim();
      if (token.trim() !== "") body.token = token.trim();
      if (isGitHub) {
        if (targetID.trim() !== "") body.repository = targetID.trim();
      } else if (Number(targetID) > 0) {
        body.project_id = Number(targetID);
      }
      const res = await api.testTicketing(provider, body);
      setResult(res);
      config.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The connection test could not run");
    } finally {
      setTesting(false);
    }
  }

  async function loadProjects() {
    setLoadingProjects(true);
    setError(null);
    try {
      const res = await api.ticketingProjects(provider);
      setProjects(res.items);
      if (res.items.length === 0) setError(isGitHub ? "This token cannot see any repositories." : "This token cannot see any projects.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not list destinations");
    } finally {
      setLoadingProjects(false);
    }
  }

  if (config.loading && !stored) return <p className="text-sm text-muted">Loading ticketing settings…</p>;
  if (config.error) return <Banner tone="danger" title="Could not read the ticketing settings">{config.error.message}</Banner>;

  const selectedOption = targetID && !(projects ?? []).some((p) => (isGitHub ? p.path_with_namespace : String(p.id)) === targetID) ? targetID : null;

  return (
    <div className="space-y-4">
      <Field label="Provider" htmlFor="ticketing-provider" hint="Choose which tracker this integration configures.">
        <Select
          id="ticketing-provider"
          value={provider}
          onChange={(e) => {
            setProvider(e.target.value);
            setResult(null);
            setMessage(null);
            setError(null);
            setProjects(null);
          }}
        >
          {PROVIDERS.map((p) => (
            <option key={p.id} value={p.id}>{p.label}</option>
          ))}
        </Select>
      </Field>

      <div className="rounded-md border border-border bg-surface-2 p-3">
        <div className="flex items-start justify-between gap-4">
          <div>
            <label htmlFor="ticketing-enabled" className="text-sm font-medium">Enable ticketing</label>
            <p className="text-xs text-muted">
              Adds “Create Ticket” to findings and creates issues through {isGitHub ? "the GitHub Issues API" : "the GitLab API"}. Off by default: nothing is sent anywhere until it is switched on.
            </p>
          </div>
          <Switch id="ticketing-enabled" checked={enabled} onCheckedChange={setEnabled} />
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={isGitHub ? "GitHub API URL" : "GitLab server URL"} htmlFor="ticketing-url" hint={isGitHub ? "Default https://api.github.com; use your GitHub Enterprise API URL if self-hosted." : "For example https://gitlab.example.com"}>
          <Input id="ticketing-url" value={url} onChange={(e) => setURL(e.target.value)} placeholder={isGitHub ? "https://api.github.com" : "https://gitlab.example.com"} spellCheck={false} />
        </Field>
        <Field
          label="Access token"
          htmlFor="ticketing-token"
          hint={
            stored?.token_set
              ? `A token is stored (${stored.token_source}). Leave blank to keep it.`
              : isGitHub
                ? "Needs repository Issues read/write permission (fine-grained: Issues: Read and write)."
                : "Needs the api scope and at least the Reporter role on the project."
          }
        >
          <Input
            id="ticketing-token"
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder={stored?.token_set ? "•••••••• (stored)" : isGitHub ? "github_pat_…" : "glpat-…"}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
      </div>

      <div className="flex items-start justify-between gap-4 rounded-md border border-border p-3">
        <div>
          <label htmlFor="ticketing-http" className="text-sm font-medium">Allow plain HTTP for an internal instance</label>
          <p className="text-xs text-muted">
            Plain HTTP is refused unless this is on <em>and</em> the server resolves to a private address. Use HTTPS anywhere a token would cross an untrusted network.
          </p>
        </div>
        <Switch id="ticketing-http" checked={allowHTTP} onCheckedChange={setAllowHTTP} />
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={isGitHub ? "Default repository" : "Default project"} htmlFor="ticketing-target" hint={isGitHub ? "owner/repo where issues are created unless the operator picks another." : "Where issues are created unless the operator picks another."}>
          <div className="flex gap-2">
            <Select id="ticketing-target" value={targetID} onChange={(e) => setTargetID(e.target.value)}>
              {isGitHub ? (
                <>
                  <option value="">No repository selected</option>
                  {selectedOption ? <option value={selectedOption}>{selectedOption}</option> : null}
                  {(projects ?? []).map((p) => (
                    <option key={p.id} value={p.path_with_namespace}>{p.path_with_namespace}</option>
                  ))}
                </>
              ) : (
                <>
                  <option value="0">No project selected</option>
                  {selectedOption ? <option value={selectedOption}>{selectedOption}</option> : null}
                  {(projects ?? []).map((p) => (
                    <option key={p.id} value={String(p.id)}>{p.path_with_namespace}</option>
                  ))}
                </>
              )}
            </Select>
            <Button size="sm" onClick={loadProjects} disabled={loadingProjects || !stored?.token_set || !stored?.url}>
              {loadingProjects ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
              Load
            </Button>
          </div>
        </Field>
        <Field label="Default labels" htmlFor="ticketing-labels" hint="Comma separated. Severity and KEV labels are added automatically.">
          <Input id="ticketing-labels" value={labels} onChange={(e) => setLabels(e.target.value)} placeholder="security, team-infra" />
        </Field>
      </div>

      <Field label="Default assignee" htmlFor="ticketing-assignee" hint={`Optional ${isGitHub ? "GitHub username" : "GitLab username or display name"}; must be visible to the token.`}>
        <Input id="ticketing-assignee" value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="e.g. dana" spellCheck={false} />
      </Field>

      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={save} disabled={saving}>
          {saving ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Save className="h-4 w-4" aria-hidden="true" />}
          Save
        </Button>
        <Button onClick={test} disabled={testing}>
          {testing ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Plug className="h-4 w-4" aria-hidden="true" />}
          Test connection
        </Button>
        {stored?.token_set ? (
          <Button
            variant="ghost"
            onClick={async () => {
              try {
                await api.saveTicketing(provider, { clear_token: true });
                config.reload();
                setMessage("Stored token removed.");
              } catch (err) {
                setError(err instanceof Error ? err.message : "Could not remove the token");
              }
            }}
          >
            Remove stored token
          </Button>
        ) : null}
      </div>

      {message ? (
        <p className="flex items-center gap-2 text-xs text-muted">
          <CheckCircle2 className="h-3.5 w-3.5 text-low" aria-hidden="true" />
          {message}
        </p>
      ) : null}
      {error ? <Banner tone="danger" title="Ticketing">{error}</Banner> : null}

      {result ? (
        <div className={`rounded-md border p-3 ${result.ok ? "border-low/30 bg-low-soft" : "border-high/30 bg-high-soft"}`}>
          <p className="text-sm font-medium">{result.summary}</p>
          <div className="mt-2">
            <ProviderChecks result={result} />
          </div>
        </div>
      ) : null}

      {stored ? (
        <dl className="grid gap-2 text-xs sm:grid-cols-2">
          <div>
            <dt className="text-subtle">Last connection test</dt>
            <dd>{stored.verified_at ? `${formatDate(stored.verified_at)} — ${stored.verify_ok ? "passed" : "failed"}` : "never run"}</dd>
          </div>
        </dl>
      ) : null}
      <p className="text-xs text-muted">Connection tests never create an issue. A ticket is created only when an operator confirms one from a finding.</p>
    </div>
  );
}
