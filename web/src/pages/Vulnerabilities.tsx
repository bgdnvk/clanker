import { ChevronLeft, ChevronRight, Filter, Search, ShieldAlert, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type Applicability, type Severity } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { navigate, useLocation } from "../lib/router";
import { applicabilityLabel, pct, pluralize, relativeTime, riskTone, severityLabel, SEVERITY_ORDER } from "../lib/format";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { ApplicabilityBadge, FixBadge, KevBadge, SeverityBadge } from "../components/badges";
import { VulnerabilityDetail } from "./VulnerabilityDetail";
import { cn } from "../lib/cn";

const APPLICABILITY_FILTERS: Applicability[] = [
  "confirmed_applicability",
  "probable",
  "potential",
  "needs_investigation",
  "validated_behavior",
];

export default function Vulnerabilities() {
  const location = useLocation();
  const params = useMemo(() => new URLSearchParams(location.split("?")[1] ?? ""), [location]);
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [severities, setSeverities] = useState<Severity[]>([]);
  const [applicability, setApplicability] = useState<Applicability[]>([]);
  const [category, setCategory] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [fix, setFix] = useState("all");
  const [asset, setAsset] = useState("all");
  const [sort, setSort] = useState("risk");
  const [openId, setOpenId] = useState<string | null>(null);
  const PAGE_SIZE = 100;
  const [offset, setOffset] = useState(0);

  // Keep the URL in sync from the handlers (not an effect) so filtering never
  // triggers a render-time navigation loop, while links stay shareable.
  const syncUrl = useCallback(
    (nextQuery: string, nextSeverities: Severity[]) => {
      const next = new URLSearchParams();
      if (nextQuery) next.set("q", nextQuery);
      if (nextSeverities.length) next.set("severity", nextSeverities.join(","));
      const qs = next.toString();
      const target = `/vulnerabilities${qs ? `?${qs}` : ""}`;
      if (location !== target) navigate(target, { replace: true });
    },
    [location],
  );

  const fetcher = useCallback(
    () =>
      api.vulnerabilities({
        q: query || undefined,
        severity: severities.length ? severities.join(",") : undefined,
        applicability: applicability.length ? applicability.join(",") : undefined,
        category: category || undefined,
        kev: kevOnly || undefined,
        fix: fix === "all" ? undefined : fix,
        asset: asset === "all" ? undefined : asset,
        sort,
        order: sort === "cve" || sort === "asset" ? "asc" : "desc",
        limit: PAGE_SIZE,
        offset: offset || undefined,
      }),
    [query, severities, applicability, category, kevOnly, fix, asset, sort, offset],
  );
  const { data, error, loading, reload } = useAsync(fetcher, [fetcher]);

  // A filter or sort change starts the list over; never keep a stale page.
  const filterKey = [query, severities.join(), applicability.join(), category, String(kevOnly), fix, asset, sort].join("|");
  useEffect(() => {
    setOffset(0);
  }, [filterKey]);

  // If the filtered total shrank below the current page, move to the last page.
  useEffect(() => {
    if (data && data.total > 0 && offset >= data.total) {
      setOffset(Math.max(0, Math.floor((data.total - 1) / PAGE_SIZE) * PAGE_SIZE));
    }
  }, [data?.total, offset]);

  const [filtersOpen, setFiltersOpen] = useState(false);
  const shown = data?.items ?? [];
  const hasFilters =
    query || severities.length > 0 || applicability.length > 0 || category || kevOnly || fix !== "all" || asset !== "all";
  const activeFilterCount =
    severities.length + applicability.length + (category ? 1 : 0) + (kevOnly ? 1 : 0) + (fix !== "all" ? 1 : 0) + (asset !== "all" ? 1 : 0);

  function clearFilters() {
    setQuery("");
    setSeverities([]);
    setApplicability([]);
    setCategory("");
    setKevOnly(false);
    setFix("all");
    setAsset("all");
  }

  return (
    <div>
      <PageHeader
        title="Findings"
        description="Review affected packages, the evidence for each match and available fixes."
        actions={
          data ? (
            <span className="rounded-lg border border-border bg-surface px-3 py-2 text-[0.8125rem] font-medium text-muted">
              {pluralize(data.total, "finding")}
              {data.facets.kev > 0 ? ` · ${data.facets.kev} KEV` : ""}
            </span>
          ) : null
        }
              help={`A finding means Clanker matched something installed on a system against a vulnerability advisory. It is evidence, not a verdict on risk: severity comes from the advisory, and the confidence tells you how sure the match is. Open a finding to see the evidence, the fix and who owns it.`}
      />

      <Card>
        <div className="flex flex-col gap-3 border-b border-border p-4">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[min(100%,16rem)] flex-1">
              <label htmlFor="vuln-search" className="sr-only">
                Search by CVE, package, or asset
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                <Input
                  id="vuln-search"
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    syncUrl(e.target.value, severities);
                  }}
                  placeholder="CVE, package, host or advisory ID…"
                  className="pl-8"
                />
              </div>
            </div>
            <div>
              <label htmlFor="sort" className="sr-only">
                Sort findings
              </label>
              <Select id="sort" value={sort} onChange={(e) => setSort(e.target.value)}>
                <option value="risk">Sort: remediation priority</option>
                <option value="severity">Sort: severity</option>
                <option value="epss">Sort: EPSS probability</option>
                <option value="kev">Sort: known exploited first</option>
                <option value="first_seen">Sort: first detected</option>
                <option value="cve">Sort: CVE</option>
                <option value="asset">Sort: asset</option>
              </Select>
            </div>
            <Button
              variant={filtersOpen ? "secondary" : "ghost"}
              size="sm"
              onClick={() => setFiltersOpen((v) => !v)}
              aria-expanded={filtersOpen}
              aria-controls="finding-filters"
            >
              <Filter className="h-3.5 w-3.5" aria-hidden="true" />
              Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}
            </Button>
          </div>

          <div id="finding-filters" hidden={!filtersOpen} className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div>
              <label htmlFor="fix" className="sr-only">
                Filter by fix availability
              </label>
              <Select id="fix" value={fix} onChange={(e) => setFix(e.target.value)}>
                <option value="all">Any fix state</option>
                <option value="available">Fix available</option>
                <option value="none">No published fix</option>
              </Select>
            </div>
            <div>
              <label htmlFor="asset" className="sr-only">
                Filter by asset
              </label>
              <Select id="asset" value={asset} onChange={(e) => setAsset(e.target.value)}>
                <option value="all">All assets</option>
                {(data?.facets.assets ?? []).map((a) => (
                  <option key={a.key} value={a.key}>
                    {a.key} ({a.count})
                  </option>
                ))}
              </Select>
            </div>
            {hasFilters ? (
              <Button variant="ghost" size="sm" onClick={clearFilters}>
                <X className="h-3.5 w-3.5" aria-hidden="true" /> Clear
              </Button>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 flex items-center gap-1 text-xs font-medium text-muted">
              <Filter className="h-3.5 w-3.5" aria-hidden="true" /> Severity
            </span>
            {SEVERITY_ORDER.map((sev) => {
              const active = severities.includes(sev);
              const count = data?.facets.severity.find((s) => s.key === sev)?.count ?? 0;
              return (
                <button
                  key={sev}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    const next = active ? severities.filter((x) => x !== sev) : [...severities, sev];
                    setSeverities(next);
                    syncUrl(query, next);
                  }}
                  className={cn(
                    "rounded-full border px-2.5 py-1 text-xs",
                    active ? "border-accent bg-accent-soft font-medium text-accent" : "border-border text-muted hover:bg-surface-2",
                  )}
                >
                  {severityLabel[sev]} <span className="num">{count}</span>
                </button>
              );
            })}
            <span className="mx-2 h-4 w-px bg-border" aria-hidden="true" />
            <button
              type="button"
              aria-pressed={kevOnly}
              onClick={() => setKevOnly((v) => !v)}
              className={cn(
                "rounded-full border px-2.5 py-1 text-xs",
                kevOnly ? "border-critical bg-critical-soft font-medium text-critical" : "border-border text-muted hover:bg-surface-2",
              )}
            >
              Known exploited (KEV) <span className="num">{data?.facets.kev ?? 0}</span>
            </button>
            <button
              type="button"
              aria-pressed={fix === "available"}
              onClick={() => setFix(fix === "available" ? "all" : "available")}
              className={cn(
                "rounded-full border px-2.5 py-1 text-xs",
                fix === "available" ? "border-accent bg-accent-soft font-medium text-accent" : "border-border text-muted hover:bg-surface-2",
              )}
            >
              Fix available <span className="num">{data?.facets.fix_available ?? 0}</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-xs font-medium text-muted">Applicability</span>
            {APPLICABILITY_FILTERS.map((app) => {
              const active = applicability.includes(app);
              return (
                <button
                  key={app}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setApplicability((s) => (active ? s.filter((x) => x !== app) : [...s, app]))}
                  className={cn(
                    "rounded-full border px-2.5 py-1 text-xs",
                    active ? "border-accent bg-accent-soft font-medium text-accent" : "border-border text-muted hover:bg-surface-2",
                  )}
                >
                  {applicabilityLabel[app]}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-xs font-medium text-muted">Category</span>
            {[
              { key: "os", label: "Operating system" },
              { key: "application", label: "Application" },
              { key: "service", label: "Network service" },
            ].map((cat) => {
              const active = category === cat.key;
              const count = data?.facets.category?.find((c) => c.key === cat.key)?.count ?? 0;
              return (
                <button
                  key={cat.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setCategory(active ? "" : cat.key)}
                  className={cn(
                    "rounded-full border px-2.5 py-1 text-xs",
                    active ? "border-accent bg-accent-soft font-medium text-accent" : "border-border text-muted hover:bg-surface-2",
                  )}
                >
                  {cat.label} <span className="num">{count}</span>
                </button>
              );
            })}
          </div>
          </div>
        </div>

        {error ? <ErrorState message={error.message} onRetry={reload} /> : null}
        {loading && !data ? <LoadingBlock label="Loading findings" /> : null}

        {data && shown.length === 0 ? (
          <EmptyState
            icon={<ShieldAlert className="h-5 w-5" />}
            title={data.total === 0 && !hasFilters ? "No findings in the assessed scope" : "No findings match these filters"}
            description={
              data.total === 0 && !hasFilters
                ? "The last scan completed without identifying applicable vulnerabilities in the packages it covered. That is not a guarantee the environment is secure — review scan coverage and limitations on the Overview page."
                : "Adjust or clear the filters to see other findings."
            }
            action={hasFilters ? <Button onClick={clearFilters}>Clear filters</Button> : undefined}
          />
        ) : null}

        {shown.length > 0 ? (
          <TableWrap>
            <Table caption="Vulnerability findings">
              <thead>
                <tr>
                  <Th>CVE / advisory</Th>
                  <Th>Affected asset</Th>
                  <Th>Package</Th>
                  <Th>Severity</Th>
                  <Th>Applicability</Th>
                  <Th>Exploitation</Th>
                  <Th>Fix</Th>
                  <Th className="text-right">Risk</Th>
                </tr>
              </thead>
              <tbody>
                {shown.map((v) => (
                  <Tr key={v.id} className="cursor-pointer" onClick={() => setOpenId(v.id)}>
                    <Td>
                      <button
                        type="button"
                        className="text-left text-[0.8125rem] font-semibold text-accent underline-offset-2 hover:underline"
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpenId(v.id);
                        }}
                      >
                        {v.cve}
                      </button>
                      <div className="mt-1 text-xs text-muted">
                        {v.source}
                        {v.aliases && v.aliases.length > 1 ? ` · ${v.aliases.length} aliases` : ""}
                      </div>
                    </Td>
                    <Td>
                      <span className="font-medium">{v.asset}</span>
                      <div className="mt-1 whitespace-nowrap text-xs text-muted">first seen {relativeTime(v.first_seen)}</div>
                    </Td>
                    <Td>
                      <span className="text-sm">{v.product}</span>
                      <div className="mono mt-1 text-xs text-muted">
                        {v.installed_version} · {v.ecosystem}
                      </div>
                    </Td>
                    <Td>
                      <SeverityBadge severity={v.severity} />
                      {v.cvss !== null ? <div className="num mt-1 text-xs text-muted">CVSS {v.cvss.toFixed(1)}</div> : null}
                    </Td>
                    <Td>
                      <ApplicabilityBadge value={v.affected} />
                    </Td>
                    <Td>
                      <div className="flex flex-col items-start gap-1">
                        {v.kev ? <KevBadge ransomware={v.kev_ransomware} /> : <span className="text-xs text-muted">Not in KEV</span>}
                        <span className="num text-xs text-muted">EPSS {pct(v.epss)}</span>
                      </div>
                    </Td>
                    <Td>
                      <FixBadge version={v.fixed_version} />
                    </Td>
                    <Td className={cn("num text-right font-semibold", riskTone(v.risk_score))}>{v.risk_score.toFixed(1)}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : null}

        {data && data.total > PAGE_SIZE ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-2">
            <span className="text-xs text-muted">
              Showing {data.items.length ? offset + 1 : 0}–{offset + data.items.length} of {data.total} findings
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="ghost"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                aria-label="Previous page"
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" /> Previous
              </Button>
              <span className="num text-xs text-muted">
                Page {Math.floor(offset / PAGE_SIZE) + 1} of {Math.ceil(data.total / PAGE_SIZE)}
              </span>
              <Button
                size="sm"
                variant="ghost"
                disabled={offset + PAGE_SIZE >= data.total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
                aria-label="Next page"
              >
                Next <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            </div>
          </div>
        ) : null}
      </Card>

      <VulnerabilityDetail id={openId} onClose={() => setOpenId(null)} />
    </div>
  );
}
