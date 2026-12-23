import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import NewScan from "../pages/NewScan";

type Target = {
  agent_id: string;
  host: string;
  os: string;
  os_version: string;
  group: string;
  tags: string[];
  online: boolean;
  watching: boolean;
  agent_state: string;
  agent_version: string;
  last_scan?: string;
  scan_status: "never" | "completed" | "failed" | "scanning" | "queued";
  findings: number;
  actionable: number;
  critical: number;
  high: number;
  kev: number;
  severity: "critical" | "high" | "medium" | "low" | "none";
  stale: boolean;
};

function makeTargets(n: number): Target[] {
  return Array.from({ length: n }, (_, i) => {
    const mod = i % 10;
    const failed = mod === 4 || mod === 5;
    const never = mod === 6 || mod === 7;
    const scanning = mod === 9;
    const queued = mod === 8;
    const critical = mod === 0;
    const high = mod === 1;
    const status: Target["scan_status"] = scanning ? "scanning" : queued ? "queued" : failed ? "failed" : never ? "never" : "completed";
    return {
      agent_id: `AGT-${String(i).padStart(6, "0")}`,
      host: `host-${String(i).padStart(6, "0")}`,
      os: i % 3 === 0 ? "Windows 11 Pro" : i % 3 === 1 ? "Ubuntu" : "Debian GNU/Linux",
      os_version: i % 3 === 0 ? "23H2" : i % 3 === 1 ? "24.04" : "13",
      group: i % 4 === 0 ? "Development" : "Infrastructure",
      tags: i % 4 === 0 ? ["environment:production"] : [],
      online: i % 5 === 0,
      watching: i % 5 === 0,
      agent_state: scanning ? "scanning" : "idle",
      agent_version: "0.4.31",
      last_scan: never || scanning || queued ? undefined : i % 2 === 0 ? "2026-12-23T12:00:00Z" : "2026-10-01T12:00:00Z",
      scan_status: status,
      findings: critical || high || mod === 2 ? 2 : 0,
      actionable: critical || high || mod === 2 ? 2 : 0,
      critical: critical ? 1 : 0,
      high: high ? 1 : 0,
      kev: 0,
      severity: critical ? "critical" : high ? "high" : mod === 2 ? "medium" : "none",
      stale: false,
    };
  });
}

function mockSelectionApi(targets: Target[]) {
  const calls: { url: string; method: string; body?: unknown }[] = [];
  const batchBodies: string[][] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const parsed = new URL(url, "http://guard.test");
    calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (parsed.pathname === "/api/settings") {
      return Response.json({ policy: { fail_on: "high", fail_on_kev: false }, offline_default: false });
    }
    if (parsed.pathname === "/api/meta") return Response.json({ tool: "clanker-guard", capabilities: {} });
    if (parsed.pathname === "/api/scan-targets/summary") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { agent_ids?: string[] };
      const ids = body.agent_ids ?? [];
      const found = targets.filter((t) => ids.includes(t.agent_id));
      return Response.json({
        total: found.length,
        online: found.filter((t) => t.online).length,
        offline: found.filter((t) => !t.online).length,
        scanning: found.filter((t) => t.scan_status === "scanning").length,
        queued: found.filter((t) => t.scan_status === "queued").length,
        failed: found.filter((t) => t.scan_status === "failed").length,
        never_scanned: found.filter((t) => t.scan_status === "never").length,
        with_findings: found.filter((t) => t.findings > 0).length,
        critical: found.filter((t) => t.critical > 0).length,
        high: found.filter((t) => t.high > 0).length,
        critical_or_high: found.filter((t) => t.critical > 0 || t.high > 0).length,
        unavailable: ids.length - found.length,
        sample_hosts: found.slice(0, 12).map((t) => t.host),
      });
    }
    if (parsed.pathname === "/api/scan-targets") {
      let items = [...targets];
      const q = parsed.searchParams;
      const text = (q.get("q") ?? "").toLowerCase();
      if (text) items = items.filter((t) => `${t.host} ${t.agent_id}`.toLowerCase().includes(text));
      if (q.get("os")) items = items.filter((t) => t.os === q.get("os"));
      if (q.get("group")) items = items.filter((t) => t.group === q.get("group"));
      if (q.get("tag")) items = items.filter((t) => t.tags.includes(q.get("tag")!));
      if (q.get("connectivity") === "online") items = items.filter((t) => t.online);
      if (q.get("connectivity") === "offline") items = items.filter((t) => !t.online);
      if (q.get("scan_status")) items = items.filter((t) => t.scan_status === q.get("scan_status"));
      if (q.get("last_scan") === "never") items = items.filter((t) => t.scan_status === "never");
      if (q.get("last_scan") === "scanned") items = items.filter((t) => Boolean(t.last_scan));
      if (q.get("severity") === "high") items = items.filter((t) => t.critical > 0 || t.high > 0);
      if (q.get("severity") === "critical") items = items.filter((t) => t.critical > 0);
      const sort = q.get("sort") ?? "hostname";
      const desc = q.get("order") === "desc";
      items.sort((a, b) => {
        if (sort === "findings" && a.findings !== b.findings) return desc ? b.findings - a.findings : a.findings - b.findings;
        if (sort === "last_scan") {
          const av = a.last_scan ?? "";
          const bv = b.last_scan ?? "";
          if (av !== bv) return desc ? bv.localeCompare(av) : av.localeCompare(bv);
        }
        return desc ? b.host.localeCompare(a.host) : a.host.localeCompare(b.host);
      });
      if (q.get("ids_only") === "1") return Response.json({ ids: items.map((t) => t.agent_id), total: items.length });
      const page = Number(q.get("page") ?? "1");
      const pageSize = Number(q.get("page_size") ?? "25");
      const total = items.length;
      const pageItems = items.slice((page - 1) * pageSize, page * pageSize);
      const facets = (key: keyof Target) => {
        const counts = new Map<string, number>();
        for (const t of targets) {
          const value = String(t[key] ?? "");
          if (value) counts.set(value, (counts.get(value) ?? 0) + 1);
        }
        return [...counts.entries()].map(([value, count]) => ({ value, count }));
      };
      return Response.json({
        items: pageItems,
        total,
        all_total: targets.length,
        page,
        page_size: pageSize,
        pages: total ? Math.ceil(total / pageSize) : 0,
        facets: {
          os: facets("os"),
          groups: facets("group"),
          tags: [{ value: "environment:production", count: targets.filter((t) => t.tags.length).length }],
          scan_statuses: facets("scan_status"),
        },
      });
    }
    if (parsed.pathname === "/api/agents/scan-batch") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { agent_ids?: string[] };
      batchBodies.push(body.agent_ids ?? []);
      return Response.json({
        accepted: (body.agent_ids ?? []).map((id) => ({ agent_id: id, task_id: `TASK-${id}`, created: true })),
        errors: [],
        created: (body.agent_ids ?? []).length,
        already_pending: 0,
        failed: 0,
      });
    }
    if (parsed.pathname === "/api/agents/scan-status") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { task_ids?: string[] };
      return Response.json({
        items: (body.task_ids ?? []).map((taskId) => {
          const agentId = taskId.replace(/^TASK-/, "");
          const target = targets.find((t) => t.agent_id === agentId)!;
          return {
            agent_id: agentId,
            host: target?.host ?? agentId,
            os: target?.os,
            online: target?.online ?? false,
            watching: target?.watching ?? false,
            state: "idle",
            task_id: taskId,
            status: "done",
          };
        }),
      });
    }
    if (parsed.pathname.startsWith("/api/agents/") && parsed.pathname.endsWith("/events")) {
      const id = parsed.pathname.split("/")[3];
      const target = targets.find((t) => t.agent_id === id);
      return Response.json({
        agent: {
          id,
          host: target?.host ?? id,
          os: target?.os ?? "",
          version: "0.4.31",
          state: "idle",
          phase: "idle",
          percent: 100,
          message: "",
          findings: 0,
          last_report_id: "",
          enrolled_at: "",
          online: target?.online ?? false,
          watching: target?.watching ?? false,
          revoked: false,
          task: { id: `TASK-${id}`, agent_id: id, kind: "scan", status: "done", requested_at: "" },
        },
        events: [],
        tasks: [{ id: `TASK-${id}`, agent_id: id, kind: "scan", status: "done", requested_at: "" }],
      });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, calls, batchBodies };
}

async function openEndpointSelection() {
  render(<NewScan />);
  await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
  await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
  await screen.findByRole("table", { name: /Systems available to scan/i });
}

beforeEach(() => {
  window.history.replaceState({}, "", "/scans/new");
});

describe("scan target selection", () => {
  it("paginates, preserves selections across pages and filters, and supports individual selection", async () => {
    const targets = makeTargets(60);
    const { calls } = mockSelectionApi(targets);
    await openEndpointSelection();

    expect(screen.getByTestId("selected-count")).toHaveTextContent("0 systems selected");
    expect(screen.getByText(/Showing 1–25 of 60/)).toBeInTheDocument();
    const table = screen.getByRole("table", { name: /Systems available to scan/i });
    expect(within(table).getAllByRole("row")).toHaveLength(26); // header + 25

    await userEvent.click(screen.getByRole("checkbox", { name: "Select all on this page" }));
    expect(screen.getByTestId("selected-count")).toHaveTextContent("25 systems selected");

    await userEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("host-000025");
    expect(screen.getByTestId("selected-count")).toHaveTextContent("25 systems selected");
    await userEvent.click(screen.getByRole("checkbox", { name: "Select host-000025" }));
    expect(screen.getByTestId("selected-count")).toHaveTextContent("26 systems selected");

    // Changing a filter keeps the selection; only the visible result set moves.
    await userEvent.selectOptions(screen.getByLabelText("Operating system"), "Windows 11 Pro");
    await waitFor(() =>
      expect(calls.some((c) => c.url.startsWith("/api/scan-targets?") && c.url.includes("os=Windows+11+Pro") && c.url.includes("page=1"))).toBe(true),
    );
    expect(screen.getByTestId("selected-count")).toHaveTextContent("26 systems selected");

    await userEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.getByTestId("selected-count")).toHaveTextContent("0 systems selected");
  }, 15000);

  it("selects all filtered results across pages and submits only the intended endpoints", async () => {
    const targets = makeTargets(60);
    const { calls, batchBodies } = mockSelectionApi(targets);
    await openEndpointSelection();

    await userEvent.selectOptions(screen.getByLabelText("Scan status"), "failed");
    await waitFor(() =>
      expect(calls.some((c) => c.url.startsWith("/api/scan-targets?") && c.url.includes("scan_status=failed") && c.url.includes("page=1"))).toBe(true),
    );
    // 60 targets have 12 failed (i % 10 === 4 or 5), six on the first page.
    await userEvent.click(screen.getByRole("button", { name: /Select all filtered results/i }));
    await waitFor(() => expect(screen.getByTestId("selected-count")).toHaveTextContent("12 systems selected"));

    await userEvent.click(screen.getByRole("button", { name: /Review & start/i }));
    expect(await screen.findByText(/Selected systems/i)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/12 selected/)).toBeInTheDocument());
    await userEvent.click(screen.getByRole("button", { name: /Start Scan/i }));

    await waitFor(() => expect(batchBodies.length).toBeGreaterThan(0));
    const submitted = batchBodies.flat();
    const expected = targets.filter((t) => t.scan_status === "failed").map((t) => t.agent_id);
    expect(submitted.sort()).toEqual(expected.sort());
    expect(await screen.findByRole("heading", { name: /Endpoint scan queued/i })).toBeInTheDocument();
  });

  it("supports quick selections and filters by host, OS, group, tag, connectivity, last scan and severity", async () => {
    const targets = makeTargets(40);
    const { calls } = mockSelectionApi(targets);
    await openEndpointSelection();

    // Quick select never-scanned endpoints across all pages of the dataset.
    await userEvent.click(screen.getByRole("button", { name: "Never scanned" }));
    await waitFor(() => expect(screen.getByTestId("selected-count")).toHaveTextContent("8 systems selected"));
    expect(calls.some((c) => c.url.includes("ids_only=1") && c.url.includes("last_scan=never"))).toBe(true);
    const neverIds = targets.filter((t) => t.scan_status === "never").map((t) => t.agent_id);
    expect(neverIds).toHaveLength(8);

    // All assets replaces the filters and adds all matching assets to the existing selection.
    await userEvent.click(screen.getByRole("button", { name: "All assets" }));
    await waitFor(() => expect(screen.getByTestId("selected-count")).toHaveTextContent("40 systems selected"));

    // Search by hostname and IP-like host.
    await userEvent.type(screen.getByLabelText("Search hostname or IP address"), "host-000004");
    await waitFor(() => expect(calls.some((c) => c.url.includes("q=host-000004"))).toBe(true));
    await userEvent.clear(screen.getByLabelText("Search hostname or IP address"));
    await userEvent.selectOptions(screen.getByLabelText("Operating system"), "Ubuntu");
    await userEvent.selectOptions(screen.getByLabelText("Asset group"), "Development");
    await userEvent.selectOptions(screen.getByLabelText("Tag"), "environment:production");
    await userEvent.selectOptions(screen.getByLabelText("Agent connectivity"), "online");
    await userEvent.selectOptions(screen.getByLabelText("Last scan"), "within:30");
    await userEvent.selectOptions(screen.getByLabelText("Vulnerability severity"), "high");
    await userEvent.selectOptions(screen.getByLabelText("Scan status"), "completed");
    await userEvent.selectOptions(screen.getByLabelText("Sort by"), "findings");
    await userEvent.selectOptions(screen.getByLabelText("Order"), "desc");
    await waitFor(() => {
      expect(calls.some((c) => c.url.includes("os=Ubuntu") && c.url.includes("group=Development") && c.url.includes("tag=environment%3Aproduction") && c.url.includes("connectivity=online") && c.url.includes("last_scan=within%3A30") && c.url.includes("severity=high") && c.url.includes("scan_status=completed") && c.url.includes("sort=findings") && c.url.includes("order=desc"))).toBe(true);
    });
  }, 15000);

  it("shows an empty state and keeps the selection stable for filter-only changes", async () => {
    mockSelectionApi(makeTargets(5));
    await openEndpointSelection();
    await userEvent.selectOptions(screen.getByLabelText("Agent connectivity"), "online");
    // No online targets in this small 5-row dataset (indices 0 and 5 would be online; only 0 is present).
    await waitFor(() => expect(screen.getByText(/Showing 1–1 of 1/)).toBeInTheDocument());
    await userEvent.selectOptions(screen.getByLabelText("Scan status"), "never");
    await waitFor(() => expect(screen.getByText(/No systems match these filters/i)).toBeInTheDocument());
    await userEvent.click(screen.getAllByRole("button", { name: /Clear filters/i }).at(-1)!);
    await screen.findByRole("table", { name: /Systems available to scan/i });
  });
});
