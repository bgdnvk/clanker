import { ArrowLeft, Download } from "lucide-react";
import { api, downloadReportExport, type ReportExportFormat } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Link } from "../lib/router";
import { formatDate, num, pct, relativeTime, riskTone, severityLabel } from "../lib/format";
import { PageHeader } from "../components/PageHeader";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Banner, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { useToast } from "../components/ui/Toast";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { ApplicabilityBadge, ConfidenceBadge, FixBadge, KevBadge, SeverityBadge } from "../components/badges";
import type { Applicability, Severity } from "../lib/api";
import { effectiveApplicability, isNotAffectedFinding, summarizeFindings } from "../lib/applicability";

interface ReportFinding {
  finding_id: string;
  product: string;
  installed_version: string;
  ecosystem: string;
  vulnerability_id: string;
  severity: Severity;
  affected: Applicability;
  effective_affected?: Applicability;
  confidence: "high" | "medium" | "low";
  cisa_kev: boolean;
  epss?: { score: number } | null;
  fixed_version?: string;
  required_build?: string;
  detected_os?: string;
  detection_method?: string;
  risk_score: number;
  source: string;
}

const FORMATS_EXPORT: ReportExportFormat[] = ["json", "markdown", "sarif", "html"];
// Separate group: these answer "what software is on this host", not "what is wrong
// with it". CSV imports into an asset register, CycloneDX into SBOM tooling.
const INVENTORY_EXPORTS: { format: ReportExportFormat; label: string; title: string }[] = [
  { format: "csv", label: "software (csv)", title: "Installed software as a CSV asset list" },
  { format: "cyclonedx", label: "cyclonedx", title: "Installed software as a CycloneDX 1.5 SBOM" },
];

export default function ReportView({ id }: { id: string }) {
  const { data, error, loading, reload } = useAsync(() => api.report(id), [id]);
  const { push } = useToast();

  async function download(format: ReportExportFormat) {
    try {
      const name = await downloadReportExport(id, format);
      push(`Downloaded ${name}`);
    } catch (err) {
      push(err instanceof Error ? err.message : String(err), "error");
    }
  }

  if (loading && !data) return <LoadingBlock label="Loading report" />;
  if (error) return <ErrorState message={error.message} onRetry={reload} />;
  if (!data) return null;

  const allFindings = (data.findings ?? []) as unknown as ReportFinding[];
  const findings = allFindings.filter((f) => !isNotAffectedFinding(f));
  // Compute the visible summary from the same findings the table shows, so a
  // historical report whose stored summary included not_affected rows still
  // matches the canonical definition and the other screens.
  const computed = summarizeFindings(allFindings);
  const summary = {
    by_severity: computed.by_severity,
    kev_count: computed.kev,
    actionable: computed.actionable,
  };
  const windows = data.windows_diagnostics;
  const excludedWindows = windows?.excluded ?? [];

  return (
    <div className="space-y-4">
      <PageHeader
        title={`Report ${data.report_id}`}
        description={
          <>
            {data.metadata.host} · {data.metadata.mode} scan · completed{" "}
            {relativeTime(data.metadata.finished_at)} · {data.metadata.offline ? "offline intelligence" : "online intelligence"} · tool{" "}
            {data.metadata.tool_version}
          </>
        }
        actions={
          <>
            <Link to="/reports" className="inline-flex items-center gap-1 text-sm text-muted hover:text-fg">
              <ArrowLeft className="h-4 w-4" aria-hidden="true" /> All reports
            </Link>
            {FORMATS_EXPORT.map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => void download(f)}
                className="inline-flex h-8 items-center gap-1 rounded-md border border-border-strong px-2.5 text-[0.8125rem] hover:bg-surface-2"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                {f}
              </button>
            ))}
            {INVENTORY_EXPORTS.map(({ format, label, title }) => (
              <button
                key={format}
                type="button"
                onClick={() => void download(format)}
                title={title}
                className="inline-flex h-8 items-center gap-1 rounded-md border border-accent/40 bg-accent-soft px-2.5 text-[0.8125rem] text-accent hover:bg-accent-soft/70"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                {label}
              </button>
            ))}
          </>
        }
      />

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {(["critical", "high", "medium", "low"] as Severity[]).map((s) => (
          <Card key={s} className="p-4">
            <p className="text-xs uppercase tracking-wide text-muted">{severityLabel[s]}</p>
            <p className="num mt-1 text-2xl font-semibold">{summary.by_severity?.[s] ?? 0}</p>
          </Card>
        ))}
        <Card className="p-4">
          <p className="text-xs uppercase tracking-wide text-muted">Known exploited</p>
          <p className="num mt-1 text-2xl font-semibold">{summary.kev_count}</p>
        </Card>
      </div>

      <Card>
        <CardHeader title="Assessment summary" description="What the scan did and did not cover" />
        <CardBody className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
          <div className="space-y-2">
            <Row label="Packages inspected" value={String(data.metadata.coverage?.packages_inspected ?? 0)} />
            <Row label="Packages with matches" value={String(data.metadata.coverage?.packages_matched ?? 0)} />
            <Row label="Advisories checked" value={String(data.metadata.coverage?.advisories_checked ?? 0)} />
            <Row label="Actionable findings" value={String(summary.actionable)} />
            <Row label="Started" value={formatDate(data.metadata.started_at)} />
            <Row label="Finished" value={formatDate(data.metadata.finished_at)} />
          </div>
          <div className="space-y-2">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted">Sources</p>
            <ul className="flex flex-wrap gap-1.5">
              {(data.metadata.coverage?.sources_used ?? []).map((s) => (
                <li key={s} className="rounded border border-border px-1.5 py-0.5 text-xs text-muted">
                  {s}
                </li>
              ))}
            </ul>
            <p className="pt-2 text-xs text-muted">
              This report describes what was checked. It is not a statement that the environment is secure: findings are
              limited to the sources, packages and detection methods listed here.
            </p>
            {(data.metadata.coverage?.limitations ?? []).length > 0 ? (
              <>
                <p className="pt-2 text-xs font-semibold uppercase tracking-wide text-muted">Limitations</p>
                <ul className="list-disc space-y-1 pl-4 text-xs text-muted">
                  {(data.metadata.coverage?.limitations ?? []).map((l) => (
                    <li key={l}>{l}</li>
                  ))}
                </ul>
              </>
            ) : null}
          </div>
        </CardBody>
      </Card>

      {windows ? (
        <Card>
          <CardHeader
            title="Windows scan diagnostics"
            description="How the installed OS build, update inventory, Windows Update Agent and Microsoft advisories were correlated"
          />
          <CardBody className="space-y-4 text-sm">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <div className="space-y-2">
                <Row label="Detected OS" value={[windows.product, windows.display_version, windows.edition].filter(Boolean).join(" ") || "unknown"} />
                <Row label="Architecture" value={windows.architecture || "unknown"} />
                <Row label="Full build" value={windows.full_build || "unknown"} />
                <Row label="Build / UBR" value={`${windows.build_number || "?"} / ${windows.ubr ?? "?"}`} />
                <Row label="Support lifecycle" value={windows.support_status || "unknown"} />
              </div>
              <div className="space-y-2">
                <Row label="Installed updates" value={String(windows.installed_update_count)} />
                <Row label="Missing updates" value={String(windows.missing_update_count)} />
                <Row label="WUA query status" value={windows.wua_status || "not reported"} />
                {windows.hidden_update_count ? <Row label="Hidden updates excluded" value={String(windows.hidden_update_count)} /> : null}
                {windows.pending_reboot ? <Row label="Pending reboot" value={(windows.pending_reboot_reasons ?? []).join(", ") || "yes"} /> : null}
                {windows.partial_install_detected ? <Row label="Partial-install check" value="mismatched core binaries" /> : null}
                {windows.offline_catalog_used ? <Row label="Offline catalog" value="used for applicability" /> : null}
                <Row label="Advisory freshness" value={windows.advisory_freshness || "unknown"} />
                <Row label="Advisory window" value={windows.advisory_oldest && windows.advisory_newest ? `${windows.advisory_oldest} → ${windows.advisory_newest} (${windows.advisory_documents})` : `${windows.advisory_documents} documents`} />
                <Row label="Fixed-build fixes" value={String(windows.fixed_build_fixes)} />
              </div>
              <div className="space-y-2">
                <Row label="CVEs evaluated" value={String(windows.cves_evaluated)} />
                <Row label="CVEs excluded" value={String(windows.cves_excluded)} />
                <Row label="Confirmed vulnerable" value={String(windows.confirmed_vulnerable)} />
                <Row label="Build-confirmed findings" value={String(windows.build_findings)} />
                <Row label="WUA-confirmed findings" value={String(windows.wua_findings)} />
                <Row label="Multi-source duplicates merged" value={String(windows.duplicate_evidence)} />
                <Row label="Uncertain assessments" value={String(windows.uncertain_assessments)} />
              </div>
              <div className="space-y-2">
                <Row label="Reopened findings" value={String(windows.reopened)} />
                <Row label="Remediated findings" value={String(windows.remediated)} />
                <Row label="Build detection confidence" value={windows.build_confidence || "unavailable"} />
                {windows.installation_type ? <Row label="Installation type" value={windows.installation_type} /> : null}
                {windows.servicing_channel ? <Row label="Servicing channel" value={windows.servicing_channel} /> : null}
                {windows.advisory_synced_at ? <Row label="Advisories synced" value={formatDate(windows.advisory_synced_at)} /> : null}
              </div>
            </div>
            {(windows.warnings ?? []).length > 0 ? (
              <div>
                <p className="text-xs font-semibold uppercase tracking-wide text-muted">Detection limitations</p>
                <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-muted">
                  {(windows.warnings ?? []).map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {(windows.support_notes ?? []).length > 0 ? (
              <p className="text-xs text-muted">{windows.support_notes?.join(" · ")}</p>
            ) : null}
            {excludedWindows.length > 0 ? (
              <details className="rounded-md border border-border p-3">
                <summary className="cursor-pointer text-sm font-medium">
                  Excluded CVEs ({excludedWindows.length}) — why they were not reported as vulnerable
                </summary>
                <div className="mt-3 max-h-96 overflow-auto">
                  <Table>
                    <thead>
                      <tr>
                        <Th>CVE</Th>
                        <Th>Status</Th>
                        <Th>Reason</Th>
                        <Th>Fixed build</Th>
                        <Th>KB</Th>
                        <Th>Method</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {excludedWindows.map((ex, idx) => (
                        <Tr key={`${ex.cve}-${ex.method ?? ""}-${ex.status}-${idx}`}>
                          <Td className="mono text-xs">{ex.cve}</Td>
                          <Td className="text-xs">{ex.status}</Td>
                          <Td className="text-xs">{ex.reason}</Td>
                          <Td className="mono text-xs">{ex.fixed_build || "—"}</Td>
                          <Td className="mono text-xs">{ex.kb || "—"}</Td>
                          <Td className="text-xs">{ex.method || "—"}</Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </div>
              </details>
            ) : null}
          </CardBody>
        </Card>
      ) : null}

      {data.metadata.complete === false ? (
        <Banner tone="warn" title="Assessment incomplete">
          <p className="text-sm">
            This report does not cover everything it was asked to assess. Findings it observed are kept, but absence of a
            finding here is not evidence that it was fixed.
          </p>
          {(data.metadata.incomplete_reasons ?? []).length > 0 ? (
            <ul className="list-disc pl-4">
              {(data.metadata.incomplete_reasons ?? []).map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          ) : null}
        </Banner>
      ) : null}

      {(data.metadata.errors ?? []).length > 0 ? (
        <Banner tone="warn" title="Degraded coverage">
          <ul className="list-disc pl-4">
            {(data.metadata.errors ?? []).map((e) => (
              <li key={e}>{e}</li>
            ))}
          </ul>
        </Banner>
      ) : null}

      <Card>
        <CardHeader title="Findings" description={`${findings.length} actionable or unresolved records`} />
        {findings.length === 0 ? (
          <CardBody>
            <p className="text-sm text-muted">
              No findings were identified within this scan's coverage. That is not a statement that the environment is
              secure — see the limitations above.
            </p>
          </CardBody>
        ) : (
          <TableWrap>
            <Table caption="Report findings">
              <thead>
                <tr>
                  <Th>CVE</Th>
                  <Th>Package</Th>
                  <Th>Severity</Th>
                  <Th>Applicability</Th>
                  <Th>Confidence</Th>
                  <Th>EPSS</Th>
                  <Th>Fix</Th>
                  <Th className="text-right">Risk</Th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <Tr key={f.finding_id + f.vulnerability_id}>
                    <Td>
                      <Link
                        to={`/vulnerabilities?q=${encodeURIComponent(f.vulnerability_id)}&asset=${encodeURIComponent(data.metadata.host)}`}
                        className="mono text-xs text-accent underline underline-offset-2"
                      >
                        {f.vulnerability_id}
                      </Link>
                      <div className="text-xs text-muted">{f.source}</div>
                    </Td>
                    <Td>
                      {f.product}
                      <div className="mono text-xs text-muted">{f.installed_version}</div>
                      {f.detection_method || f.required_build ? (
                        <div className="text-xs text-muted">
                          {f.detection_method ?? ""}
                          {f.required_build ? ` · required build ${f.required_build}` : ""}
                        </div>
                      ) : null}
                    </Td>
                    <Td>
                      <SeverityBadge severity={f.severity} />
                      {f.cisa_kev ? <div className="mt-1"><KevBadge /></div> : null}
                    </Td>
                    <Td>
                      <ApplicabilityBadge value={effectiveApplicability(f) as Applicability} />
                    </Td>
                    <Td>
                      <ConfidenceBadge value={f.confidence} />
                    </Td>
                    <Td className="num text-xs">{pct(f.epss?.score ?? null)}</Td>
                    <Td>
                      <FixBadge version={f.fixed_version} />
                    </Td>
                    <Td className={`num text-right font-semibold ${riskTone(f.risk_score)}`}>{num(f.risk_score)}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <div className="flex flex-wrap gap-2">
        <Button onClick={() => void download("json")}>Download JSON</Button>
        <Button onClick={() => void download("sarif")}>Download SARIF</Button>
        <Button onClick={() => void download("html")}>Download HTML</Button>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-border/60 pb-1.5">
      <span className="text-muted">{label}</span>
      <span className="num font-medium">{value}</span>
    </div>
  );
}
