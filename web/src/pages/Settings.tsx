import * as Tabs from "@radix-ui/react-tabs";
import { Check, Loader2, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { api, ApiError, getToken, setToken, type FeedResponse } from "../lib/api";
import { navigate } from "../lib/router";
import { useAsync } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import Improvement from "./Improvement";
import { TicketingSettings } from "../components/TicketingSettings";
import { AISettings } from "../components/AISettings";
import { IssueAutomation } from "../components/IssueAutomation";
import { AuditLog } from "../components/AuditLog";
import { AccessPanel } from "../components/AccessPanel";
import IntelligenceSync from "../components/IntelligenceSync";
import { Collapsible } from "../components/ui/Collapsible";
import { formatDate, relativeTime } from "../lib/format";
import { PageHeader } from "../components/PageHeader";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Banner, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Field, Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { useToast } from "../components/ui/Toast";
import { DetailRow } from "../components/ui/DetailRow";
import { ToggleRow } from "../components/ui/ToggleRow";

const TABS = ["general", "intelligence", "integrations", "ai", "automation", "improvement", "access", "audit"] as const;

export default function Settings({ initialTab: initialTabProp }: { initialTab?: string } = {}) {
  const [params, updateParams] = useUrlState();
  const tabParam = params.get("tab");
  const access = useAsync(() => api.accessMe());
  const can = access.data?.permissions ?? { read: true, write: false, admin: false };
  const isAdmin = Boolean(can.admin);
  // An unknown or stale tab value must fall back instead of rendering nothing.
  const tab =
    TABS.includes((tabParam ?? "") as (typeof TABS)[number])
      ? (tabParam as string)
      : initialTabProp && TABS.includes(initialTabProp as (typeof TABS)[number])
        ? initialTabProp
        : "general";
  // Endpoint agents moved to the top-level Fleet screen; keep old bookmarks working.
  const legacyAgents = tabParam === "agents";
  useEffect(() => {
    if (legacyAgents) navigate("/fleet", { replace: true });
  }, [legacyAgents]);
  if (legacyAgents) return <LoadingBlock label="Opening Fleet" />;
  // Wait for the access probe before rendering configuration tabs so a
  // non-administrator never sees controls that the server will refuse.
  if (access.loading && !access.data) {
    return (
      <div>
        <PageHeader
          title="Administration"
          description="Manage scanner policies, intelligence feeds, integrations and access."
        />
        <LoadingBlock label="Checking access" />
      </div>
    );
  }
  // Configuration is administrator-only. A viewer or operator who reaches this
  // address directly (or through an old bookmark) gets an honest access notice
  // rather than a screen of controls the server will refuse.
  const restrictedNonAdmin = Boolean(access.data?.role) && !isAdmin;
  if (restrictedNonAdmin) {
    return (
      <div>
        <PageHeader
          title="Administration"
          description="Manage scanner policies, intelligence feeds, integrations and access."
          help={`Configuration for the scanner, the vulnerability data it uses, integrations, and the people who can sign in. Daily work happens on the other pages; this one is for setup and governance.`}
        />
        <Banner tone="info" title="Administrator role required">
          Application settings are available to administrators. Your account can still view findings, assets, scans and
          remediation, and you can manage your own details in Profile &amp; Account.
        </Banner>
        <div className="mt-3">
          <Button variant="secondary" size="sm" onClick={() => navigate("/account")}>
            Open Profile &amp; Account
          </Button>
        </div>
      </div>
    );
  }
  return (
    <div>
      <PageHeader
        title="Administration"
        description="Manage scanner policies, intelligence feeds, integrations and access."
              help={`Configuration for the scanner, the vulnerability data it uses, integrations, and the people who can sign in. Daily work happens on the other pages; this one is for setup and governance.`}
      />
      <Tabs.Root
        value={tab}
        onValueChange={(value) => updateParams({ tab: value === "general" ? null : value })}
      >
        <Tabs.List className="mb-5 flex flex-wrap gap-1 border-b border-border" aria-label="Settings sections">
          {[
            ["general", "General"],
            ["intelligence", "Intelligence"],
            ["integrations", "Integrations"],
            ["ai", "AI & Models"],
            ["automation", "Issue automation"],
            ["improvement", "Continuous improvement"],
            ["access", "Access"],
            ["audit", "Audit log"],
          ]
            .filter(([value]) => value !== "access" || can.admin)
            .map(([value, label]) => (
            <Tabs.Trigger
              key={value}
              value={value}
              className="rounded-t-md border-b-2 border-transparent px-2.5 py-2.5 text-[0.8125rem] text-muted hover:text-fg data-[state=active]:border-accent data-[state=active]:font-medium data-[state=active]:text-accent"
            >
              {label}
            </Tabs.Trigger>
          ))}
        </Tabs.List>

        <Tabs.Content value="general">
          <GeneralTab />
          <GeneralOperations />
        </Tabs.Content>

        <Tabs.Content value="intelligence">
          <IntelligenceTab />
        </Tabs.Content>
        <Tabs.Content value="integrations">
          <Card>
            <CardHeader
              title="Ticketing integrations"
              description="Create remediation tickets from findings in GitLab or GitHub Issues. Access tokens are stored on the server and never returned to the browser."
            />
            <CardBody>
              <TicketingSettings />
            </CardBody>
          </Card>
        </Tabs.Content>

        <Tabs.Content value="ai">
          <AISettings />
        </Tabs.Content>

        <Tabs.Content value="automation">
          <IssueAutomation />
        </Tabs.Content>

        <Tabs.Content value="audit">
          <Card>
            <CardHeader
              title="Audit log"
              description="Durable record of changes made through the dashboard. Survives log rotation."
            />
            <CardBody>
              <AuditLog />
            </CardBody>
          </Card>
        </Tabs.Content>

        <Tabs.Content value="improvement">
          <Improvement />
        </Tabs.Content>
        <Tabs.Content value="access">
          <AccessTab />
          {isAdmin ? (
            <Card className="mt-3">
              <CardHeader
                title="Accounts and roles"
                description="Who can sign in, and what each account may do. Changes apply immediately."
              />
              <CardBody>
                <AccessPanel />
              </CardBody>
            </Card>
          ) : (
            <Banner tone="info" title="Account management needs the administrator role">
              You can still use Remediation, Findings and Scans. Ask an administrator for account changes.
            </Banner>
          )}
        </Tabs.Content>
      </Tabs.Root>
    </div>
  );
}

function GeneralTab() {
  const { data, error, loading, reload } = useAsync(() => api.settings());
  const meta = useAsync(() => api.meta());
  const { push } = useToast();
  const [failOn, setFailOn] = useState("");
  const [failOnKev, setFailOnKev] = useState(false);
  const [offlineDefault, setOfflineDefault] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!data) return;
    setFailOn(data.policy.fail_on ?? "");
    setFailOnKev(data.policy.fail_on_kev);
    setOfflineDefault(data.offline_default);
  }, [data]);

  if (loading && !data) return <LoadingBlock label="Loading settings" />;
  if (error) return <ErrorState message={error.message} onRetry={reload} />;
  if (!data) return null;

  async function save() {
    setSaving(true);
    try {
      await api.saveSettings({
        policy: { fail_on: failOn, fail_on_kev: failOnKev },
        offline_default: offlineDefault,
      });
      push("Settings saved");
    } catch (err) {
      push(err instanceof ApiError ? err.message : String(err), "error");
    } finally {
      setSaving(false);
    }
  }

  const deriv = meta.data?.derivations;
  return (
    <div className="space-y-3">
      {deriv && (deriv.failed > 0 || deriv.pending > 0) ? (
        <Banner tone={deriv.failed > 0 ? "danger" : "warn"} title="Report derivations need repair">
          {deriv.failed > 0
            ? `${deriv.failed} report derivation${deriv.failed === 1 ? "" : "s"} failed: ${deriv.last_error || "see server logs"}. The next repair sweep and duplicate uploads retry automatically.`
            : `${deriv.pending} report derivation${deriv.pending === 1 ? "" : "s"} are pending repair. Remediation, trends and diagnostics will update as they complete.`}
        </Banner>
      ) : null}
      <Card>
        <CardHeader title="Assessment policy" description="Applied to new scans and the CLI exit code. Detection is unchanged." />
      <CardBody className="max-w-2xl space-y-4">
        <Field
          label="Failure threshold"
          htmlFor="policy-fail-on"
          hint="Exit code 2 when an actionable finding is at or above this severity."
        >
          <Select id="policy-fail-on" value={failOn} onChange={(e) => setFailOn(e.target.value)}>
            <option value="">Never fail (report only)</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
        </Field>
        <ToggleRow
          id="policy-kev"
          checked={failOnKev}
          onChange={setFailOnKev}
          label="Fail when a known-exploited finding is actionable"
        />
        <Collapsible title="Advanced scanner behaviour" summary="offline default, air-gapped hosts">
          <ToggleRow
            id="offline-default"
            checked={offlineDefault}
            onChange={setOfflineDefault}
            label="Default new scans to offline (cached intelligence)"
            hint="Useful on air-gapped hosts; requires a populated cache."
          />
        </Collapsible>
        <div className="flex items-center gap-2 pt-1">
          <Button variant="primary" onClick={save} disabled={saving}>
            {saving ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Check className="h-4 w-4" aria-hidden="true" />}
            Save changes
          </Button>
          <span className="text-xs text-muted">Stored locally in the assessment cache.</span>
        </div>
      </CardBody>
    </Card>
    </div>
  );
}

function IntelligenceTab() {
  return (
    <div className="space-y-3">
      <IntelligenceSync />
      <FeedsLegacy />
    </div>
  );
}

// FeedsLegacy keeps the KEV/EPSS/NVD overview, cache counts and the NVD key
// card; the live synchronization view above owns progress and controls.
function FeedsLegacy() {
  const { data, error, loading, reload } = useAsync(() => api.feeds());
  const { push } = useToast();
  const [updating, setUpdating] = useState(false);
  const [nvdKey, setNvdKey] = useState("");
  const [savingKey, setSavingKey] = useState(false);

  async function update() {
    setUpdating(true);
    try {
      await api.updateFeeds();
      push("Feed update started");
      window.setTimeout(() => {
        reload();
        setUpdating(false);
      }, 2500);
    } catch (err) {
      setUpdating(false);
      push(err instanceof ApiError ? err.message : String(err), "error");
    }
  }

  async function saveKey() {
    setSavingKey(true);
    try {
      await api.nvdKey(nvdKey.trim());
      setNvdKey("");
      push("NVD API key saved; the next sync uses the keyed rate limit");
      reload();
    } catch (err) {
      push(err instanceof ApiError ? err.message : String(err), "error");
    } finally {
      setSavingKey(false);
    }
  }

  async function clearKey() {
    setSavingKey(true);
    try {
      await api.nvdKey("");
      push("NVD API key removed");
      reload();
    } catch (err) {
      push(err instanceof ApiError ? err.message : String(err), "error");
    } finally {
      setSavingKey(false);
    }
  }

  if (loading && !data) return <LoadingBlock label="Loading intelligence status" />;
  if (error) return <ErrorState message={error.message} onRetry={reload} />;
  if (!data) return null;

  const stale = data.feeds.filter((f) => f.stale);
  return (
    <div className="space-y-3">
      <Card>
        <CardHeader
          title="Vulnerability intelligence"
          description="Advisories are cached locally; a failed sync is never treated as 'no vulnerabilities'."
          actions={
            <Button onClick={update} disabled={updating}>
              {updating ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
              Update intelligence
            </Button>
          }
        />
        <CardBody>
          {stale.length > 0 ? (
            <div className="mb-3">
              <Banner tone="warn" title="Some sources are stale">
                {stale.map((f) => `${f.source} (${relativeTime(f.last_sync)})`).join(", ")}. Findings may be incomplete.
              </Banner>
            </div>
          ) : null}
          {(data.feeds ?? []).length === 0 ? (
            <div className="space-y-2">
              <p className="text-sm text-muted">No intelligence has been downloaded yet.</p>
              <p className="text-sm text-muted">Run an update to fetch CISA KEV and FIRST EPSS.</p>
            </div>
          ) : (
            <FeedTable feeds={data.feeds ?? []} />
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Local cache" />
        <CardBody className="grid grid-cols-1 gap-2 text-sm sm:grid-cols-3">
          <Count label="Advisories" value={data.counts.advisories} />
          <Count label="KEV records" value={data.counts.kev} />
          <Count label="EPSS scores" value={data.counts.epss} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader
          title="NVD API key"
          description="An optional key from NVD raises the sync rate limit from 5 to 50 requests per 30 seconds — the difference between minutes and hours for the first full download."
        />
        <CardBody className="space-y-3">
          <p className="flex items-center gap-1.5 text-sm">
            <span className="text-muted">Status:</span>
            {data.nvd_api_key_configured ? (
              <Badge className="border-low/30 bg-low-soft text-low">configured</Badge>
            ) : (
              <Badge className="border-border bg-surface-2 text-muted">not configured</Badge>
            )}
          </p>
          <p className="text-xs text-muted">
            Request a free key at{" "}
            <a
              href="https://nvd.nist.gov/developers/request-an-api-key"
              target="_blank"
              rel="noreferrer"
              className="text-accent underline underline-offset-2"
            >
              nvd.nist.gov/developers/request-an-api-key
            </a>{" "}
            (takes minutes to arrive by email). The key is stored only on this server, is never shown again after saving,
            and is used solely to authenticate syncs to NVD.
          </p>
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              saveKey();
            }}
          >
            <div className="min-w-[18rem] flex-1">
              <label htmlFor="nvd-key" className="sr-only">
                NVD API key
              </label>
              <Input
                id="nvd-key"
                type="password"
                autoComplete="off"
                placeholder={data.nvd_api_key_configured ? "enter a new key to replace the stored one" : "paste your NVD API key"}
                value={nvdKey}
                onChange={(e) => setNvdKey(e.target.value)}
              />
            </div>
            <Button type="submit" variant="primary" disabled={savingKey || nvdKey === ""}>
              {savingKey ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
              Save key
            </Button>
            {data.nvd_api_key_configured ? (
              <Button type="button" variant="secondary" disabled={savingKey} onClick={clearKey}>
                Remove key
              </Button>
            ) : null}
          </form>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Sources and their limits" />
        <CardBody>
          <ul className="space-y-2 text-sm text-muted">
            <li><span className="font-medium text-fg">OSV</span> — package and distribution advisories. Coverage and record shape differ per ecosystem.</li>
            <li><span className="font-medium text-fg">CISA KEV</span> — confirmed exploitation in the wild. A small catalog, so absence proves nothing.</li>
            <li><span className="font-medium text-fg">FIRST EPSS</span> — exploitation probability from a statistical model; not proof of exploitability.</li>
            <li className="text-xs">Feeds update over HTTPS from the official publishers. Nothing about your endpoints is uploaded.</li>
          </ul>
        </CardBody>
      </Card>
    </div>
  );
}

function AccessTab() {
  const { data, error, loading, reload } = useAsync(() => api.settings());
  const [token, setTokenValue] = useState(getToken());
  const { push } = useToast();
  if (loading && !data) return <LoadingBlock label="Loading access settings" />;
  if (error) return <ErrorState message={error.message} onRetry={reload} />;
  if (!data) return null;

  return (
    <div className="space-y-3">
      <Card>
        <CardHeader title="API access" description="The interface and CLI share one local API." />
        <CardBody className="max-w-2xl space-y-3 text-sm">
          <DetailRow label="Cache path" value={<span className="mono text-xs">{data.cache_path}</span>} />
          <DetailRow label="Tool version" value={<span className="mono text-xs">{data.tool_version}</span>} />
          <DetailRow
            label="Authentication"
            value={
              data.password_required && data.token_required ? (
                <span className="flex flex-wrap items-center gap-1.5">
                  <Badge className="border-low/30 bg-low-soft text-low">password sign-in</Badge>
                  <Badge className="border-border bg-surface-2 text-muted">+ API token</Badge>
                </span>
              ) : data.password_required ? (
                <Badge className="border-low/30 bg-low-soft text-low">password sign-in</Badge>
              ) : data.token_required ? (
                <Badge className="border-low/30 bg-low-soft text-low">token required</Badge>
              ) : (
                <Badge className="border-border bg-surface-2 text-muted">loopback only</Badge>
              )
            }
          />
          <p className="text-xs text-muted">
            The server binds to 127.0.0.1 by default. Binding to any other address requires a credential.
            {data.password_required && data.auth ? (
              <>
                {" "}
                Sign-in sessions last <span className="mono">{data.auth.session_ttl}</span> and are stored in the 0600 file{" "}
                <span className="mono">{data.auth.auth_file}</span>. Change the password on the host with{" "}
                <span className="mono">clanker vuln auth set-password</span>.
              </>
            ) : (
              <>
                {" "}
                Create a dashboard password with <span className="mono">clanker vuln auth set-password</span> to sign in
                from a browser instead of pasting <span className="mono">CLANKER_GUARD_TOKEN</span>.
              </>
            )}
          </p>
          <Field
            label="API token"
            htmlFor="api-token"
            hint="Only needed without a password sign-in: scripts and the endpoint agent send it as X-Guard-Token. Kept in memory for this tab only, never stored in the browser."
          >
            <div className="flex gap-2">
              <Input
                id="api-token"
                type="password"
                value={token}
                onChange={(e) => setTokenValue(e.target.value)}
                autoComplete="off"
                placeholder="CLANKER_GUARD_TOKEN value"
              />
              <Button
                onClick={() => {
                  setToken(token);
                  push(token ? "Token set for this tab" : "Token cleared");
                  reload();
                }}
              >
                Save
              </Button>
            </div>
          </Field>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Capabilities in this build" description="What the interface will and will not do" />
        <CardBody>
          <ul className="grid grid-cols-1 gap-2 text-sm sm:grid-cols-2">
            {Object.entries(data.capabilities).map(([key, enabled]) => (
              <li key={key} className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2">
                <span className="mono text-xs">{key}</span>
                {enabled ? (
                  <Badge className="border-low/30 bg-low-soft text-low">available</Badge>
                ) : (
                  <Badge className="border-border bg-surface-2 text-muted">not in this build</Badge>
                )}
              </li>
            ))}
          </ul>
        </CardBody>
      </Card>
    </div>
  );
}

function FeedTable({ feeds }: { feeds: FeedResponse["feeds"] }) {
  return (
    <TableWrap>
      <Table caption="Intelligence feed status">
        <thead>
          <tr>
            <Th>Source</Th>
            <Th>Last sync</Th>
            <Th className="text-right">Records</Th>
            <Th>State</Th>
          </tr>
        </thead>
        <tbody>
          {feeds.map((f) => (
            <Tr key={f.source}>
              <Td className="font-medium">{f.source}</Td>
              <Td className="text-xs" title={formatDate(f.last_sync)}>{relativeTime(f.last_sync)}</Td>
              <Td className="num text-right">{f.records.toLocaleString()}</Td>
              <Td>
                {f.stale ? (
                  <Badge className="border-high/30 bg-high-soft text-high">stale</Badge>
                ) : (
                  <Badge className="border-low/30 bg-low-soft text-low">fresh</Badge>
                )}
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}

function Count({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <p className="text-xs uppercase tracking-wide text-muted">{label}</p>
      <p className="num mt-0.5 text-lg font-semibold">{value.toLocaleString()}</p>
    </div>
  );
}


/**
 * Operational settings: the jobs that keep the data current and the exits that keep it
 * recoverable. Deliberately small — three numbers and two buttons, all of which do
 * something the server would otherwise only do when a human remembered.
 */
function GeneralOperations() {
  const settings = useAsync(() => api.settings());
  const { push } = useToast();
  const [webhook, setWebhook] = useState("");
  const [secret, setSecret] = useState("");
  const [secretSet, setSecretSet] = useState(false);
  const [clearSecret, setClearSecret] = useState(false);
  const [digestHours, setDigestHours] = useState(24);
  const [refreshHours, setRefreshHours] = useState(24);
  const [runbookTemplate, setRunbookTemplate] = useState("");
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    const vals = settings.data as unknown as Record<string, unknown> | undefined;
    if (!vals || loaded) return;
    const ops = (vals.operations ?? {}) as Record<string, string>;
    setWebhook(ops["notify.webhook_url"] ?? "");
    setSecretSet(Boolean(vals.webhook_secret_set));
    setDigestHours(Number(ops["notify.digest_hours"] ?? "24") || 24);
    setRefreshHours(Number(ops["feeds.refresh_hours"] ?? "24") || 24);
    setRunbookTemplate(ops["runbook.template"] ?? "");
    setLoaded(true);
  }, [settings.data, loaded]);

  async function save() {
    setSaving(true);
    try {
      const operations: Record<string, string> = {
        "notify.webhook_url": webhook.trim(),
        "notify.digest_hours": String(digestHours),
        "feeds.refresh_hours": String(refreshHours),
        "runbook.template": runbookTemplate,
      };
      // The server never returns the secret. Blank means "leave unchanged";
      // removing it requires the explicit clear control.
      if (secret.trim()) operations["notify.webhook_secret"] = secret.trim();
      const saved = await api.saveSettings({ operations, clear_webhook_secret: clearSecret });
      setSecret("");
      setClearSecret(false);
      setSecretSet(Boolean(saved.webhook_secret_set));
      push("Operational settings saved");
      settings.reload();
    } catch (err) {
      push(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  }

  async function runSweep() {
    setBusy("sweep");
    try {
      await api.runMaintenance();
      push("Expired acceptances re-checked, history pruned, digest evaluated");
    } catch (err) {
      push(err instanceof Error ? err.message : "Sweep failed");
    } finally {
      setBusy(null);
    }
  }

  async function backupNow() {
    setBusy("backup");
    try {
      const res = await api.backup();
      push(`Snapshot written: ${res.name}`);
    } catch (err) {
      push(err instanceof Error ? err.message : "Backup failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card className="mt-3">
      <CardHeader
        title="Operations"
        description="Scheduled freshness, the one channel that tells a human work is late, and a tested way to take a copy."
      />
      <CardBody className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Notification webhook" htmlFor="ops-webhook" hint="Receives a JSON digest when work is overdue. One message per interval, signed when a secret is set.">
            <Input id="ops-webhook" value={webhook} onChange={(e) => setWebhook(e.target.value)} placeholder="https://hooks.example.com/clanker" />
          </Field>
          <Field
            label="Webhook signing secret"
            htmlFor="ops-secret"
            hint={
              secretSet
                ? "A signing secret is saved and never returned by the API. Leave blank to keep it, or check the clear option below."
                : "Optional. Sent as X-Guard-Signature (HMAC-SHA256 of the body)."
            }
          >
            <Input
              id="ops-secret"
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder={secretSet ? "•••• saved — leave blank to keep" : ""}
              autoComplete="off"
            />
            {secretSet ? (
              <label className="mt-1 flex items-center gap-2 text-xs text-muted">
                <input
                  type="checkbox"
                  checked={clearSecret}
                  onChange={(e) => setClearSecret(e.target.checked)}
                  aria-label="Clear saved webhook signing secret"
                />
                Clear the saved signing secret
              </label>
            ) : null}
          </Field>
          <Field label="Digest interval (hours)" htmlFor="ops-digest">
            <Input id="ops-digest" type="number" min={1} max={168} value={digestHours} onChange={(e) => setDigestHours(Number(e.target.value))} />
          </Field>
          <Field label="Intelligence refresh (hours)" htmlFor="ops-feeds" hint="KEV and EPSS. Priority and SLAs depend on them staying current.">
            <Input id="ops-feeds" type="number" min={1} max={168} value={refreshHours} onChange={(e) => setRefreshHours(Number(e.target.value))} />
          </Field>
        </div>
        <Field
          label="Remediation runbook template"
          htmlFor="ops-runbook"
          hint="Included in every ticket as “Team runbook”. Placeholders: {{asset}} {{hostname}} {{team}} {{product}} {{installed_version}} {{fixed_version}} {{cve}} {{severity}} {{ssh_command}} {{runbook_url}}"
        >
          <textarea
            id="ops-runbook"
            value={runbookTemplate}
            onChange={(e) => setRunbookTemplate(e.target.value)}
            rows={4}
            spellCheck={false}
            className="mono w-full rounded-md border border-border bg-surface px-2.5 py-2 text-xs leading-relaxed text-fg"
            placeholder={"1. Confirm the change window in #ops.\n2. Announce the change.\n3. Apply the fix and run the verification step.\n4. Re-scan from Clanker Guard, then close the ticket."}
          />
        </Field>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" onClick={save} disabled={saving}>
            {saving ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Check className="h-4 w-4" aria-hidden="true" />}
            Save
          </Button>
          <Button onClick={runSweep} disabled={busy !== null}>
            {busy === "sweep" ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
            Run maintenance now
          </Button>
          <Button onClick={backupNow} disabled={busy !== null}>
            {busy === "backup" ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Check className="h-4 w-4" aria-hidden="true" />}
            Back up database
          </Button>
        </div>
        <p className="text-xs text-muted">
          The backup button needs a backup directory on the server (<span className="mono">--backup-dir</span>). History older
          than the retention window is pruned automatically; work items keep their evidence.
        </p>
      </CardBody>
    </Card>
  );
}
