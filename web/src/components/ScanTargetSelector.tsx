import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronLeft, ChevronRight, Loader2, Search } from "lucide-react";
import { api, type ScanTarget, type ScanTargetQuery } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { formatDate, relativeTime } from "../lib/format";
import { Card, CardBody, CardHeader } from "./ui/Card";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Field, Input, Select } from "./ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";

const PAGE_SIZES = [25, 50, 100] as const;

type ScanTargetSelectorProps = {
  selected: string[];
  onChange: (ids: string[]) => void;
  onReview: () => void;
};

type FilterState = {
  q: string;
  os: string;
  group: string;
  tag: string;
  connectivity: string;
  lastScan: string;
  severity: string;
  scanStatus: string;
  sort: string;
  order: string;
};

const EMPTY_FILTERS: FilterState = {
  q: "",
  os: "",
  group: "",
  tag: "",
  connectivity: "",
  lastScan: "",
  severity: "",
  scanStatus: "",
  sort: "hostname",
  order: "asc",
};

function queryFromFilters(filters: FilterState, page: number, pageSize: number): ScanTargetQuery {
  return {
    q: filters.q.trim() || undefined,
    os: filters.os || undefined,
    group: filters.group || undefined,
    tag: filters.tag || undefined,
    connectivity: filters.connectivity || undefined,
    last_scan: filters.lastScan || undefined,
    severity: filters.severity || undefined,
    scan_status: filters.scanStatus || undefined,
    sort: filters.sort || undefined,
    order: filters.order || undefined,
    page,
    page_size: pageSize,
  };
}

function SelectAllCheckbox({
  checked,
  indeterminate,
  onChange,
  disabled,
}: {
  checked: boolean;
  indeterminate: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);
  return (
    <input
      ref={ref}
      type="checkbox"
      className="h-4 w-4"
      aria-label="Select all on this page"
      checked={checked}
      disabled={disabled}
      onChange={(e) => onChange(e.target.checked)}
    />
  );
}

function statusBadge(status: ScanTarget["scan_status"]) {
  switch (status) {
    case "completed":
      return <Badge className="border-low/30 bg-low-soft text-low">completed</Badge>;
    case "failed":
      return <Badge className="border-critical/30 bg-critical-soft text-critical">failed</Badge>;
    case "scanning":
      return <Badge className="border-accent/40 bg-accent-soft text-accent">scanning</Badge>;
    case "queued":
      return <Badge className="border-high/30 bg-high-soft text-high">queued</Badge>;
    default:
      return <Badge className="border-border bg-surface-2 text-muted">never</Badge>;
  }
}

function facetOptions(facets: { value: string; count: number }[] | undefined, current: string) {
  const options = facets ?? [];
  if (current && !options.some((o) => o.value === current)) {
    return [...options, { value: current, count: 0 }];
  }
  return options;
}

export function ScanTargetSelector({ selected, onChange, onReview }: ScanTargetSelectorProps) {
  const [filters, setFilters] = useState<FilterState>(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(25);
  const [quickDays, setQuickDays] = useState(30);
  const [selectingAll, setSelectingAll] = useState(false);
  const [selectionError, setSelectionError] = useState<string | null>(null);

  const query = useMemo(() => queryFromFilters(filters, page, pageSize), [filters, page, pageSize]);
  const queryKey = JSON.stringify(query);
  const { data, error, loading, reload } = useAsync(() => api.scanTargets(query), [queryKey]);

  const selectedSet = useMemo(() => new Set(selected), [selected]);
  const rows = data?.items ?? [];
  const allOnPageSelected = rows.length > 0 && rows.every((r) => selectedSet.has(r.agent_id));
  const someOnPageSelected = rows.some((r) => selectedSet.has(r.agent_id));

  function changeFilter<K extends keyof FilterState>(key: K, value: FilterState[K]) {
    setSelectionError(null);
    setFilters((cur) => ({ ...cur, [key]: value }));
    setPage(1);
  }

  function clearFilters() {
    setSelectionError(null);
    setFilters((cur) => ({ ...EMPTY_FILTERS, sort: cur.sort, order: cur.order }));
    setPage(1);
  }

  function mergeSelection(ids: string[]) {
    if (ids.length === 0) return;
    onChange(Array.from(new Set([...selected, ...ids])));
  }

  function toggleOne(id: string, checked: boolean) {
    if (checked) onChange(Array.from(new Set([...selected, id])));
    else onChange(selected.filter((x) => x !== id));
  }

  function togglePage(checked: boolean) {
    if (checked) mergeSelection(rows.map((r) => r.agent_id));
    else {
      const pageIds = new Set(rows.map((r) => r.agent_id));
      onChange(selected.filter((id) => !pageIds.has(id)));
    }
  }

  function sortBy(field: string) {
    changeFilter("sort", field);
    if (filters.sort === field) {
      changeFilter("order", filters.order === "asc" ? "desc" : "asc");
    } else {
      changeFilter("order", field === "findings" ? "desc" : "asc");
    }
  }

  async function selectAllFiltered(override?: Partial<FilterState>) {
    setSelectingAll(true);
    setSelectionError(null);
    try {
      const nextFilters = override ? { ...EMPTY_FILTERS, ...override } : filters;
      const idsQuery: ScanTargetQuery = {
        q: nextFilters.q.trim() || undefined,
        os: nextFilters.os || undefined,
        group: nextFilters.group || undefined,
        tag: nextFilters.tag || undefined,
        connectivity: nextFilters.connectivity || undefined,
        last_scan: nextFilters.lastScan || undefined,
        severity: nextFilters.severity || undefined,
        scan_status: nextFilters.scanStatus || undefined,
        sort: nextFilters.sort || undefined,
        order: nextFilters.order || undefined,
      };
      const allIds: string[] = [];
      // The server accepts selections up to 10,000; request the full matching
      // set at once so not only the visible page is selected.
      const res = await api.scanTargetIds(idsQuery);
      allIds.push(...res.ids);
      mergeSelection(allIds);
    } catch (err) {
      setSelectionError(err instanceof Error ? err.message : "Could not select the matching systems.");
    } finally {
      setSelectingAll(false);
    }
  }

  function applyQuick(name: string) {
    let next: Partial<FilterState>;
    switch (name) {
      case "all":
        next = {};
        break;
      case "scanned":
        next = { lastScan: "scanned" };
        break;
      case "never":
        next = { lastScan: "never" };
        break;
      case "failed":
        next = { scanStatus: "failed" };
        break;
      case "critical-high":
        next = { severity: "high" };
        break;
      case "stale":
        next = { lastScan: `older:${Math.max(1, Math.min(3650, Math.trunc(quickDays) || 30))}` };
        break;
      default:
        return;
    }
    const merged = { ...EMPTY_FILTERS, sort: filters.sort, order: filters.order, ...next };
    setFilters(merged);
    setPage(1);
    void selectAllFiltered(merged);
  }

  const osOptions = facetOptions(data?.facets?.os, filters.os);
  const groupOptions = facetOptions(data?.facets?.groups, filters.group);
  const tagOptions = facetOptions(data?.facets?.tags, filters.tag);
  const total = data?.total ?? 0;
  const allTotal = data?.all_total ?? 0;
  const pages = data?.pages ?? 0;
  const start = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);

  return (
    <div className="space-y-3" aria-busy={loading}>
      <div className="sticky top-16 z-10 rounded-lg border border-accent/30 bg-surface/95 p-3 shadow-sm backdrop-blur lg:top-[72px]" role="region" aria-label="Selection toolbar">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold" aria-live="polite" data-testid="selected-count">
            {selected.length.toLocaleString()} {selected.length === 1 ? "system" : "systems"} selected
          </span>
          <Button size="sm" variant="secondary" onClick={() => void selectAllFiltered()} disabled={selectingAll || loading || total === 0}>
            {selectingAll ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : null}
            Select all filtered results
          </Button>
          <Button size="sm" variant="ghost" onClick={() => onChange([])} disabled={selected.length === 0}>
            Clear selection
          </Button>
          {loading && data ? (
            <span className="text-xs text-muted" role="status">Updating…</span>
          ) : null}
          <Button size="sm" variant="primary" className="ml-auto" onClick={onReview} disabled={selected.length === 0 || selectingAll}>
            Review &amp; start
          </Button>
        </div>
        {selectionError ? <p className="mt-2 text-xs text-critical" role="alert">{selectionError}</p> : null}
      </div>

      <Card>
        <CardHeader
          title="Choose systems to scan"
          description="Enrolled endpoints are listed with their latest assessment data. Each endpoint pulls the request at its next check-in, so no inbound connection is opened to it."
        />
        <CardBody className="space-y-4">
          {error ? <ErrorState message={error.message} onRetry={reload} /> : null}
          {allTotal === 0 && data && !error ? (
            <Banner tone="warn" title="No endpoints are enrolled yet">
              Install the agent on an endpoint first — Fleet has a copy-and-paste command that enrolls it and reports
              back. Until then there is nothing to scan from here.
            </Banner>
          ) : null}
          {allTotal > 0 || error || !data ? (
            <>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                <div className="sm:col-span-2">
                  <Field label="Search hostname or IP address" htmlFor="scan-target-search">
                    <div className="relative">
                      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                      <Input
                        id="scan-target-search"
                        value={filters.q}
                        onChange={(e) => changeFilter("q", e.target.value)}
                        placeholder="e.g. web-01 or 192.168.1.20"
                        className="pl-8"
                      />
                    </div>
                  </Field>
                </div>
                <Field label="Operating system" htmlFor="scan-target-os">
                  <Select id="scan-target-os" value={filters.os} onChange={(e) => changeFilter("os", e.target.value)}>
                    <option value="">All operating systems</option>
                    {osOptions.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.value}{o.count ? ` (${o.count})` : ""}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Asset group" htmlFor="scan-target-group">
                  <Select id="scan-target-group" value={filters.group} onChange={(e) => changeFilter("group", e.target.value)}>
                    <option value="">All groups</option>
                    {groupOptions.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.value}{o.count ? ` (${o.count})` : ""}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Tag" htmlFor="scan-target-tag">
                  <Select id="scan-target-tag" value={filters.tag} onChange={(e) => changeFilter("tag", e.target.value)}>
                    <option value="">All tags</option>
                    {tagOptions.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.value}{o.count ? ` (${o.count})` : ""}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Agent connectivity" htmlFor="scan-target-connectivity">
                  <Select id="scan-target-connectivity" value={filters.connectivity} onChange={(e) => changeFilter("connectivity", e.target.value)}>
                    <option value="">Any connectivity</option>
                    <option value="online">Online</option>
                    <option value="offline">Offline</option>
                  </Select>
                </Field>
                <Field label="Last scan" htmlFor="scan-target-last-scan">
                  <Select id="scan-target-last-scan" value={filters.lastScan} onChange={(e) => changeFilter("lastScan", e.target.value)}>
                    <option value="">Any scan date</option>
                    <option value="never">Never scanned</option>
                    <option value="within:7">Scanned in the last 7 days</option>
                    <option value="within:30">Scanned in the last 30 days</option>
                    <option value="within:90">Scanned in the last 90 days</option>
                    <option value="older:7">Not scanned in the last 7 days</option>
                    <option value="older:30">Not scanned in the last 30 days</option>
                  </Select>
                </Field>
                <Field label="Vulnerability severity" htmlFor="scan-target-severity">
                  <Select id="scan-target-severity" value={filters.severity} onChange={(e) => changeFilter("severity", e.target.value)}>
                    <option value="">Any severity</option>
                    <option value="critical">Critical</option>
                    <option value="high">Critical or high</option>
                    <option value="medium">Medium or higher</option>
                    <option value="low">Low or higher</option>
                  </Select>
                </Field>
                <Field label="Scan status" htmlFor="scan-target-status">
                  <Select id="scan-target-status" value={filters.scanStatus} onChange={(e) => changeFilter("scanStatus", e.target.value)}>
                    <option value="">Any status</option>
                    <option value="never">Never scanned</option>
                    <option value="completed">Completed</option>
                    <option value="failed">Failed</option>
                    <option value="scanning">Scanning</option>
                    <option value="queued">Queued</option>
                  </Select>
                </Field>
                <div className="flex items-end gap-2">
                  <Field label="Sort by" htmlFor="scan-target-sort" className="flex-1">
                    <Select id="scan-target-sort" value={filters.sort} onChange={(e) => changeFilter("sort", e.target.value)}>
                      <option value="hostname">Hostname</option>
                      <option value="last_scan">Last scan date</option>
                      <option value="findings">Vulnerability count</option>
                    </Select>
                  </Field>
                  <Field label="Order" htmlFor="scan-target-order" className="w-24">
                    <Select id="scan-target-order" value={filters.order} onChange={(e) => changeFilter("order", e.target.value)}>
                      <option value="asc">Asc</option>
                      <option value="desc">Desc</option>
                    </Select>
                  </Field>
                </div>
                <div className="flex items-end">
                  <Button size="sm" variant="ghost" onClick={clearFilters} disabled={loading}>
                    Clear filters
                  </Button>
                </div>
              </div>

              <div>
                <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Quick selections</p>
                <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Quick selections">
                  <Button size="sm" variant="secondary" disabled={selectingAll || loading} onClick={() => applyQuick("all")}>All assets</Button>
                  <Button size="sm" variant="secondary" disabled={selectingAll || loading} onClick={() => applyQuick("scanned")}>Previously scanned</Button>
                  <Button size="sm" variant="secondary" disabled={selectingAll || loading} onClick={() => applyQuick("never")}>Never scanned</Button>
                  <Button size="sm" variant="secondary" disabled={selectingAll || loading} onClick={() => applyQuick("failed")}>Failed scans</Button>
                  <Button size="sm" variant="secondary" disabled={selectingAll || loading} onClick={() => applyQuick("critical-high")}>Critical or high vulnerabilities</Button>
                  <span className="inline-flex items-center gap-1">
                    <label htmlFor="scan-target-quick-days" className="sr-only">Days since last scan</label>
                    <Input
                      id="scan-target-quick-days"
                      type="number"
                      min={1}
                      max={3650}
                      value={quickDays}
                      onChange={(e) => setQuickDays(Number(e.target.value))}
                      className="h-9 w-20 text-xs"
                      aria-label="Days since last scan"
                    />
                    <Button size="sm" variant="secondary" disabled={selectingAll || loading} onClick={() => applyQuick("stale")}>
                      Not scanned within {Math.max(1, Math.min(3650, Math.trunc(quickDays) || 30))} days
                    </Button>
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-muted">
                  Quick selections and Select all filtered results add every matching system across all pages to the
                  current selection. Clear selection resets the selection only.
                </p>
              </div>

              {loading && !data ? <LoadingBlock label="Loading scan targets" /> : null}
              {data && total === 0 && allTotal > 0 ? (
                <EmptyState
                  title="No systems match these filters"
                  description="Clear the filters or choose a different operating system, group, tag or scan status."
                  action={<Button size="sm" onClick={clearFilters}>Clear filters</Button>}
                />
              ) : null}
              {data && total > 0 ? (
                <>
                  <TableWrap>
                    <div className="min-w-[860px]">
                      <Table caption="Systems available to scan">
                        <thead>
                          <tr>
                            <Th className="w-10">
                              <SelectAllCheckbox
                                checked={allOnPageSelected}
                                indeterminate={!allOnPageSelected && someOnPageSelected}
                                onChange={togglePage}
                                disabled={rows.length === 0}
                              />
                            </Th>
                            <Th>System</Th>
                            <Th>Operating system</Th>
                            <Th>Group / tags</Th>
                            <Th>Agent</Th>
                            <Th>Last scan</Th>
                            <Th>Scan status</Th>
                            <Th className="text-right">
                              <button type="button" className="font-semibold uppercase tracking-wide hover:text-accent" onClick={() => sortBy("findings")} aria-label="Sort rows by vulnerability count">
                                Findings {filters.sort === "findings" ? (filters.order === "asc" ? "↑" : "↓") : ""}
                              </button>
                            </Th>
                          </tr>
                        </thead>
                        <tbody>
                          {rows.map((target) => {
                            const checked = selectedSet.has(target.agent_id);
                            return (
                              <Tr key={target.agent_id} className={checked ? "bg-accent-soft/50" : undefined}>
                                <Td>
                                  <input
                                    type="checkbox"
                                    className="h-4 w-4"
                                    checked={checked}
                                    onChange={(e) => toggleOne(target.agent_id, e.target.checked)}
                                    aria-label={`Select ${target.host}`}
                                  />
                                </Td>
                                <Td>
                                  <span className="mono text-xs font-medium">{target.host}</span>
                                  {target.ip_address && target.ip_address !== target.host ? (
                                    <span className="mono block text-xs text-subtle">{target.ip_address}</span>
                                  ) : null}
                                  <span className="block text-xs text-subtle">{target.agent_id}</span>
                                </Td>
                                <Td>
                                  <span>{target.os || "Unknown"}</span>
                                  {target.os_version ? <span className="block text-xs text-subtle">{target.os_version}</span> : null}
                                </Td>
                                <Td>
                                  <span className="text-xs font-medium">{target.group}</span>
                                  {target.tags.length > 0 ? (
                                    <span className="mt-1 flex flex-wrap gap-1">
                                      {target.tags.map((tag) => (
                                        <Badge key={tag} className="border-border bg-surface-2 text-[0.65rem] text-muted">{tag}</Badge>
                                      ))}
                                    </span>
                                  ) : null}
                                </Td>
                                <Td>
                                  <span className="text-xs">
                                    {target.online ? (
                                      <Badge className="border-low/30 bg-low-soft text-low">online</Badge>
                                    ) : (
                                      <Badge className="border-border bg-surface-2 text-muted">offline</Badge>
                                    )}
                                  </span>
                                  <span className="mt-1 block text-xs text-subtle">{target.agent_version || "agent"}</span>
                                </Td>
                                <Td>
                                  {target.last_scan ? (
                                    <span className="text-xs" title={formatDate(target.last_scan)}>{relativeTime(target.last_scan)}</span>
                                  ) : (
                                    <span className="text-xs text-subtle">Never</span>
                                  )}
                                </Td>
                                <Td>{statusBadge(target.scan_status)}</Td>
                                <Td className="text-right">
                                  <span className="num text-sm font-medium">{target.findings}</span>
                                  {target.critical > 0 || target.high > 0 ? (
                                    <span className="mt-1 flex flex-wrap justify-end gap-1">
                                      {target.critical > 0 ? <Badge className="border-critical/30 bg-critical-soft text-critical">{target.critical} crit</Badge> : null}
                                      {target.high > 0 ? <Badge className="border-high/30 bg-high-soft text-high">{target.high} high</Badge> : null}
                                    </span>
                                  ) : null}
                                </Td>
                              </Tr>
                            );
                          })}
                        </tbody>
                      </Table>
                    </div>
                  </TableWrap>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3 text-xs text-muted">
                    <span>
                      Showing {start.toLocaleString()}–{end.toLocaleString()} of {total.toLocaleString()}
                      {total !== allTotal ? ` (filtered from ${allTotal.toLocaleString()})` : ""}
                    </span>
                    <div className="flex flex-wrap items-center gap-2">
                      <label className="flex items-center gap-1">
                        Rows per page
                        <Select
                          aria-label="Rows per page"
                          className="h-9 w-20 text-xs"
                          value={pageSize}
                          onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}
                        >
                          {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
                        </Select>
                      </label>
                      <Button size="sm" variant="ghost" onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page <= 1 || loading} aria-label="Previous page">
                        <ChevronLeft className="h-4 w-4" aria-hidden="true" /> Prev
                      </Button>
                      <span aria-live="polite">Page {page} of {Math.max(1, pages)}</span>
                      <Button size="sm" variant="ghost" onClick={() => setPage((p) => Math.min(Math.max(1, pages), p + 1))} disabled={page >= pages || loading} aria-label="Next page">
                        Next <ChevronRight className="h-4 w-4" aria-hidden="true" />
                      </Button>
                    </div>
                  </div>
                </>
              ) : null}
            </>
          ) : null}
        </CardBody>
      </Card>
    </div>
  );
}

export default ScanTargetSelector;
