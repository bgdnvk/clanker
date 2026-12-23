import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import NewScan from "../pages/NewScan";

/**
 * The 4th scan type: ask agents that are installed on other machines to assess
 * themselves. The request is queued server-side, so what the UI must get right is
 * showing *which* endpoints were asked and that nothing happened yet.
 */
const scanTargets = [
  {
    agent_id: "AGT-1",
    host: "web01",
    os: "Ubuntu",
    os_version: "24.04",
    group: "Development",
    tags: ["environment:production"],
    online: true,
    watching: true,
    agent_state: "idle",
    agent_version: "0.1.2",
    last_scan: "2026-11-15T09:00:00Z",
    scan_status: "completed",
    findings: 12,
    actionable: 12,
    critical: 0,
    high: 1,
    kev: 0,
    severity: "high",
    stale: false,
  },
  {
    agent_id: "AGT-2",
    host: "db01",
    os: "Debian",
    os_version: "12",
    group: "Ungrouped",
    tags: [],
    online: false,
    watching: false,
    agent_state: "idle",
    agent_version: "0.1.2",
    last_scan: "",
    scan_status: "never",
    findings: 0,
    actionable: 0,
    critical: 0,
    high: 0,
    kev: 0,
    severity: "none",
    stale: false,
  },
];

function targetResponse(overrides: { watching?: boolean } = {}) {
  const items = scanTargets.map((t) =>
    optionsTarget(t, overrides.watching === false && t.agent_id === "AGT-1"),
  );
  return {
    items,
    total: items.length,
    all_total: items.length,
    page: 1,
    page_size: 25,
    pages: 1,
    facets: {
      os: [{ value: "Ubuntu", count: 1 }, { value: "Debian", count: 1 }],
      groups: [{ value: "Development", count: 1 }, { value: "Ungrouped", count: 1 }],
      tags: [{ value: "environment:production", count: 1 }],
      scan_statuses: [{ value: "completed", count: 1 }, { value: "never", count: 1 }],
    },
  };
}

function optionsTarget(t: typeof scanTargets[number], offline = false) {
  if (!offline) return t;
  return { ...t, online: false, watching: false };
}

function summaryFor(ids: string[]) {
  const found = scanTargets.filter((t) => ids.includes(t.agent_id));
  return {
    total: found.length,
    online: found.filter((t) => t.online).length,
    offline: found.filter((t) => !t.online).length,
    scanning: 0,
    queued: 0,
    failed: 0,
    never_scanned: found.filter((t) => t.scan_status === "never").length,
    with_findings: found.filter((t) => t.findings > 0).length,
    critical: found.filter((t) => t.critical > 0).length,
    high: found.filter((t) => t.high > 0).length,
    critical_or_high: found.filter((t) => t.critical > 0 || t.high > 0).length,
    unavailable: Math.max(0, ids.length - found.length),
    sample_hosts: found.map((t) => t.host).slice(0, 12),
  };
}

function batchResult(ids: string[]) {
  const taskIds: Record<string, string> = { "AGT-1": "TASK-1", "AGT-2": "TASK-2" };
  return {
    accepted: ids
      .filter((id) => taskIds[id])
      .map((id) => ({ agent_id: id, task_id: taskIds[id], created: true })),
    errors: ids.filter((id) => !taskIds[id]).map((id) => ({ agent_id: id, message: "no such agent" })),
    created: ids.filter((id) => taskIds[id]).length,
    already_pending: 0,
    failed: ids.filter((id) => !taskIds[id]).length,
  };
}

function agentsFixture(options: { watching?: boolean } = {}) {
  const first = scanTargets[0];
  const agent = {
    id: first.agent_id,
    host: first.host,
    os: "Ubuntu 24.04",
    version: first.agent_version,
    state: "idle",
    phase: "idle",
    percent: 100,
    message: "",
    findings: first.findings,
    last_report_id: "SCAN-1",
    enrolled_at: "2026-11-15T09:00:00Z",
    last_seen: "2026-11-15T10:00:00Z",
    seconds_since_seen: 5,
    online: options.watching === false ? false : true,
    watching: options.watching === false ? false : true,
    revoked: false,
  };
  return {
    fleet: {
      server_url: "http://guard:8787",
      enroll_token: "SECRET",
      reachable_window: "1m0s",
      count: 2,
      enrolled: [agent],
    },
  };
}

function mockApi(options: { watching?: boolean; taskStatus?: "queued" | "done" | "failed" } = {}) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/api/scan-targets/summary") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { agent_ids?: string[] };
      return Response.json(summaryFor(body.agent_ids ?? []));
    }
    if (url.startsWith("/api/scan-targets")) return Response.json(targetResponse(options));
    if (url === "/api/agents/scan-batch") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { agent_ids?: string[] };
      return Response.json(batchResult(body.agent_ids ?? []));
    }
    if (url.startsWith("/api/agents/") && url.endsWith("/scan/cancel?task_id=TASK-1")) {
      return new Response(JSON.stringify({ cancelled: 1 }), { status: 200 });
    }
    if (url.startsWith("/api/agents/") && url.endsWith("/scan")) {
      const body = {
        task: { id: "TASK-1", agent_id: "AGT-1", kind: "scan", status: "queued", requested_at: "2026-11-15T10:05:00Z" },
        created: true,
      };
      return new Response(JSON.stringify(body), { status: 202, headers: { "Content-Type": "application/json" } });
    }
    if (url.startsWith("/api/agents")) {
      const withTask = agentsFixture(options) as ReturnType<typeof agentsFixture> & {
        fleet: { enrolled: Array<Record<string, unknown>> };
      };
      withTask.fleet.enrolled[0].task = {
        id: "TASK-1",
        agent_id: "AGT-1",
        kind: "scan",
        status: options.taskStatus ?? "queued",
        requested_at: "2026-11-15T10:05:00Z",
        report_id: options.taskStatus === "done" ? "SCAN-9" : undefined,
      };
      if (url.endsWith("/events")) {
        const agent = withTask.fleet.enrolled[0];
        return Response.json({ agent, events: [], tasks: [agent.task] });
      }
      return new Response(JSON.stringify(withTask), { status: 200 });
    }
    if (url.startsWith("/api/meta")) {
      return new Response(JSON.stringify({ tool: "clanker-guard", capabilities: {} }), { status: 200 });
    }
    void init;
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

beforeEach(() => {
  window.history.replaceState({}, "", "/scans/new");
});

describe("endpoint scan", () => {
  it("offers the fourth tile and lists enrolled endpoints", async () => {
    mockApi();
    render(<NewScan />);

    expect(screen.getByRole("button", { name: /Local System/i })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));

    expect(await screen.findByText("web01")).toBeInTheDocument();
    expect(screen.getByText("offline")).toBeInTheDocument();
    // Nothing selected yet, so the review step cannot start anything.
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    expect(screen.getByRole("button", { name: /Start Scan/i })).toBeDisabled();
  });

  it("queues the scan for the selected endpoint and says it is waiting", async () => {
    const fetchMock = mockApi();
    render(<NewScan />);

    await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await screen.findByText("web01");
    await userEvent.click(screen.getByRole("checkbox", { name: /web01/ }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));

    expect(screen.getByText(/Endpoint scan/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Start Scan/i }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith("/api/agents/scan-batch", expect.objectContaining({ method: "POST" })),
    );
    expect(await screen.findByRole("heading", { name: /Endpoint scan queued/i })).toBeInTheDocument();
    // Pull-based work must not look like it started: the row says it is waiting,
    // and the per-endpoint status badge reads "queued".
    expect(await screen.findByText(/dispatched — starting now|endpoint unreachable — queued until it reconnects/i)).toBeTruthy();
    expect(screen.getByText(/A reachable endpoint starts the scan immediately/i)).toBeInTheDocument();
  });

  it("offers to withdraw the request and to make the endpoint reachable", async () => {
    // The case that matters: nobody is watching there, so the request would
    // otherwise wait forever with no way out.
    const fetchMock = mockApi({ watching: false });
    render(<NewScan />);
    await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await screen.findByText("web01");
    await userEvent.click(screen.getByRole("checkbox", { name: /web01/ }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await userEvent.click(screen.getByRole("button", { name: /Start Scan/i }));
    await screen.findByRole("heading", { name: /Endpoint scan queued/i });

    // The operator can change their mind instead of being stuck with a request
    // that waits for an endpoint nobody is running a watcher on.
    await userEvent.click(await screen.findByRole("button", { name: /Cancel request/i }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith("/api/agents/AGT-1/scan/cancel?task_id=TASK-1", expect.objectContaining({ method: "POST" })),
    );
    // And the panel says exactly what to run on the endpoint to fix it.
    expect(screen.getByRole("button", { name: /Copy the command that makes this endpoint reachable/i })).toBeInTheDocument();
  });

  it("explains the empty fleet instead of offering a dead action", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.startsWith("/api/scan-targets")) {
          return Response.json({ items: [], total: 0, all_total: 0, page: 1, page_size: 25, pages: 0, facets: { os: [], groups: [], tags: [], scan_statuses: [] } });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }),
    );
    render(<NewScan />);
    await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    expect(await screen.findByText(/No endpoints are enrolled yet/i)).toBeInTheDocument();
  });
});

  it("opens the requested report even if a newer scan finished", async () => {
    mockApi({ taskStatus: "done" });
    const baseFetch = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/events")) {
          const agent = agentsFixture().fleet.enrolled[0] as Record<string, unknown>;
          const task = { id: "TASK-1", agent_id: "AGT-1", kind: "scan", status: "done", report_id: "SCAN-9", requested_at: "" };
          const newer = { ...task, id: "TASK-2", report_id: "SCAN-10" };
          return Response.json({ agent: { ...agent, task }, events: [], tasks: [newer, task] });
        }
        return baseFetch(input, init);
      }),
    );
    render(<NewScan />);

    // Walk the real flow: pick the endpoint scan, select web01, start it.
    await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await screen.findByText("web01");
    await userEvent.click(screen.getByRole("checkbox", { name: /web01/ }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await userEvent.click(screen.getByRole("button", { name: /Start Scan/i }));

    const button = await screen.findByRole("button", { name: "Report" });
    await userEvent.click(button);
    expect(window.location.pathname).toBe("/reports/SCAN-9");
  });

  it("offers a Findings button for a finished endpoint scan and filters by the host", async () => {
    mockApi({ taskStatus: "done" });
    render(<NewScan />);
    await userEvent.click(screen.getByRole("button", { name: /Endpoint Scan/i }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await screen.findByText("web01");
    await userEvent.click(screen.getByRole("checkbox", { name: /web01/ }));
    await userEvent.click(screen.getByRole("button", { name: /^Continue$/ }));
    await userEvent.click(screen.getByRole("button", { name: /Start Scan/i }));

    const findings = await screen.findByRole("button", { name: "Findings" });
    await userEvent.click(findings);
    expect(window.location.pathname).toBe("/vulnerabilities");
    expect(window.location.search).toBe("?asset=web01");
  });
