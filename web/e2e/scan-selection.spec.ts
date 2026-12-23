import { test, expect, type Page } from "@playwright/test";

type Target = {
  agent_id: string;
  host: string;
  ip_address?: string;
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
    const host = i === 3 ? "10.20.30.40" : `host-${String(i).padStart(6, "0")}`;
    return {
      agent_id: `AGT-${String(i).padStart(6, "0")}`,
      host,
      ip_address: i === 3 ? host : i % 7 === 0 ? `10.0.${(i >> 8) & 255}.${i & 255}` : undefined,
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

async function mockScanSelection(page: Page, targets: Target[]) {
  const batchBodies: string[][] = [];
  const targetRequests: string[] = [];
  const filterItems = (params: URLSearchParams) => {
    let items = [...targets];
    const text = (params.get("q") ?? "").toLowerCase();
    if (text) items = items.filter((t) => `${t.host} ${t.ip_address ?? ""}`.toLowerCase().includes(text));
    if (params.get("os")) items = items.filter((t) => t.os === params.get("os"));
    if (params.get("group")) items = items.filter((t) => t.group === params.get("group"));
    if (params.get("tag")) items = items.filter((t) => t.tags.includes(params.get("tag")!));
    if (params.get("connectivity") === "online") items = items.filter((t) => t.online);
    if (params.get("connectivity") === "offline") items = items.filter((t) => !t.online);
    if (params.get("scan_status")) items = items.filter((t) => t.scan_status === params.get("scan_status"));
    if (params.get("last_scan") === "never") items = items.filter((t) => t.scan_status === "never");
    if (params.get("last_scan") === "scanned") items = items.filter((t) => Boolean(t.last_scan));
    if (params.get("last_scan")?.startsWith("within:")) {
      const days = Number(params.get("last_scan")!.split(":")[1]);
      const cutoff = Date.now() - days * 86_400_000;
      items = items.filter((t) => t.last_scan && Date.parse(t.last_scan) >= cutoff);
    }
    if (params.get("last_scan")?.startsWith("older:")) {
      const days = Number(params.get("last_scan")!.split(":")[1]);
      const cutoff = Date.now() - days * 86_400_000;
      items = items.filter((t) => !t.last_scan || Date.parse(t.last_scan) < cutoff);
    }
    if (params.get("severity") === "high") items = items.filter((t) => t.critical > 0 || t.high > 0);
    if (params.get("severity") === "critical") items = items.filter((t) => t.critical > 0);
    if (params.get("severity") === "medium") items = items.filter((t) => t.severity !== "none" && t.severity !== "low");
    const sort = params.get("sort") ?? "hostname";
    const desc = params.get("order") === "desc";
    items.sort((a, b) => {
      if (sort === "findings" && a.findings !== b.findings) return desc ? b.findings - a.findings : a.findings - b.findings;
      if (sort === "last_scan") {
        const av = a.last_scan ?? "";
        const bv = b.last_scan ?? "";
        if (av !== bv) return desc ? bv.localeCompare(av) : av.localeCompare(bv);
      }
      return desc ? b.host.localeCompare(a.host) : a.host.localeCompare(b.host);
    });
    return items;
  };
  await page.route("**/api/scan-targets**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === "/api/scan-targets/summary") {
      const body = req.postDataJSON() as { agent_ids?: string[] };
      const ids = body.agent_ids ?? [];
      const found = targets.filter((t) => ids.includes(t.agent_id));
      await route.fulfill({
        json: {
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
        },
      });
      return;
    }
    targetRequests.push(url.pathname + url.search);
    const items = filterItems(url.searchParams);
    if (url.searchParams.get("ids_only") === "1") {
      await route.fulfill({ json: { ids: items.map((t) => t.agent_id), total: items.length } });
      return;
    }
    const pageNo = Number(url.searchParams.get("page") ?? "1");
    const pageSize = Number(url.searchParams.get("page_size") ?? "25");
    const facets = (key: keyof Target) => {
      const counts = new Map<string, number>();
      for (const t of targets) {
        const value = String(t[key] ?? "");
        if (value) counts.set(value, (counts.get(value) ?? 0) + 1);
      }
      return [...counts.entries()].map(([value, count]) => ({ value, count }));
    };
    await route.fulfill({
      json: {
        items: items.slice((pageNo - 1) * pageSize, pageNo * pageSize),
        total: items.length,
        all_total: targets.length,
        page: pageNo,
        page_size: pageSize,
        pages: items.length ? Math.ceil(items.length / pageSize) : 0,
        facets: {
          os: facets("os"),
          groups: facets("group"),
          tags: [{ value: "environment:production", count: targets.filter((t) => t.tags.length).length }],
          scan_statuses: facets("scan_status"),
        },
      },
    });
  });
  await page.route("**/api/agents/scan-batch", async (route) => {
    const body = route.request().postDataJSON() as { agent_ids?: string[] };
    const ids = body.agent_ids ?? [];
    batchBodies.push(ids);
    await route.fulfill({
      json: {
        accepted: ids.map((id) => ({ agent_id: id, task_id: `TASK-${id}`, created: true })),
        errors: [],
        created: ids.length,
        already_pending: 0,
        failed: 0,
      },
    });
  });
  await page.route("**/api/agents/scan-status", async (route) => {
    const body = route.request().postDataJSON() as { task_ids?: string[] };
    await route.fulfill({
      json: {
        items: (body.task_ids ?? []).map((taskId) => {
          const agentId = taskId.replace(/^TASK-/, "");
          const target = targets.find((t) => t.agent_id === agentId);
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
      },
    });
  });
  return { batchBodies, targetRequests };
}

async function openSelection(page: Page) {
  await page.goto("/scans/new");
  await page.getByRole("button", { name: /Endpoint Scan/i }).click();
  await page.getByRole("button", { name: /^Continue$/ }).click();
  await expect(page.getByRole("table", { name: /Systems available to scan/i })).toBeVisible();
}

for (const n of [300, 1000, 10000]) {
  test(`bulk selection works across pages for ${n} assets and submits only matching systems`, async ({ page }) => {
    const targets = makeTargets(n);
    const { batchBodies, targetRequests } = await mockScanSelection(page, targets);
    await openSelection(page);

    await expect(page.getByTestId("selected-count")).toHaveText(`0 systems selected`);
    await expect(page.getByText(new RegExp(`Showing 1–25 of ${n.toLocaleString()}`))).toBeVisible();

    // Select all filtered results selects every matching asset across all pages.
    await page.getByRole("button", { name: /Select all filtered results/i }).click();
    await expect(page.getByTestId("selected-count")).toHaveText(`${n.toLocaleString()} systems selected`);
    await expect(page.getByText(new RegExp(`Showing 1–25 of ${n.toLocaleString()}`))).toBeVisible();
    await page.getByRole("button", { name: "Clear selection" }).click();
    await expect(page.getByTestId("selected-count")).toHaveText("0 systems selected");

    // Individual selection survives pagination and filtering.
    await page.getByRole("checkbox", { name: "Select all on this page" }).check();
    await expect(page.getByTestId("selected-count")).toHaveText("25 systems selected");
    await page.getByRole("button", { name: "Next page" }).click();
    await expect(page.getByText("host-000025")).toBeVisible();
    await page.getByRole("checkbox", { name: "Select host-000025" }).check();
    await expect(page.getByTestId("selected-count")).toHaveText("26 systems selected");
    await page.getByLabel("Operating system").selectOption("Windows 11 Pro");
    await expect.poll(() => targetRequests.some((r) => r.includes("os=Windows+11+Pro") && r.includes("page=1"))).toBe(true);
    await expect(page.getByTestId("selected-count")).toHaveText("26 systems selected");

    // Clear and use a quick selection spanning all pages; failed assets are 1/5 of the data.
    await page.getByRole("button", { name: "Clear selection" }).click();
    await page.getByRole("button", { name: "Failed scans", exact: true }).click();
    const failed = targets.filter((t) => t.scan_status === "failed").map((t) => t.agent_id);
    await expect(page.getByTestId("selected-count")).toHaveText(`${failed.length.toLocaleString()} systems selected`);
    await expect(page.getByLabel("Scan status")).toHaveValue("failed");

    await page.getByRole("button", { name: /Review & start/i }).click();
    await expect(page.getByText(/Selected systems/i)).toBeVisible();
    await expect(page.getByText(new RegExp(`${failed.length.toLocaleString()} selected`))).toBeVisible();
    await page.getByRole("button", { name: /Start Scan/i }).click();
    await expect(page.getByRole("heading", { name: /Endpoint scan queued/i })).toBeVisible();
    await expect.poll(() => batchBodies.reduce((count, chunk) => count + chunk.length, 0)).toBe(failed.length);
    const submitted = batchBodies.flat().sort();
    expect(submitted).toEqual([...failed].sort());
  });
}

test("filters by IP, severity, connectivity and sorts by findings while preserving selection", async ({ page }) => {
  const targets = makeTargets(60);
  const { targetRequests } = await mockScanSelection(page, targets);
  await openSelection(page);

  await page.getByLabel("Search hostname or IP address").fill("10.20.30.40");
  await expect(page.getByText("10.20.30.40").first()).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "Select 10.20.30.40" })).toBeVisible();
  await page.getByLabel("Search hostname or IP address").fill("");
  await page.getByLabel("Vulnerability severity").selectOption("high");
  await page.getByLabel("Agent connectivity").selectOption("online");
  await page.getByLabel("Sort by").selectOption("findings");
  await page.getByLabel("Order").selectOption("desc");
  await expect.poll(() => targetRequests.some((r) => r.includes("severity=high") && r.includes("connectivity=online") && r.includes("sort=findings") && r.includes("order=desc"))).toBe(true);

  // Quick selection adds matching systems; Clear selection resets only the selection.
  await page.getByRole("button", { name: "All assets", exact: true }).click();
  await expect(page.getByTestId("selected-count")).toHaveText("60 systems selected");
  await page.getByRole("button", { name: "Clear selection" }).click();
  await expect(page.getByTestId("selected-count")).toHaveText("0 systems selected");
  await expect(page.getByRole("table", { name: /Systems available to scan/i })).toBeVisible();
});

test("shows an explicit error when the target list cannot be loaded", async ({ page }) => {
  await page.route("**/api/scan-targets**", async (route) => {
    await route.fulfill({ status: 503, json: { error: "target index unavailable" } });
  });
  await page.goto("/scans/new");
  await page.getByRole("button", { name: /Endpoint Scan/i }).click();
  await page.getByRole("button", { name: /^Continue$/ }).click();
  await expect(page.getByText(/target index unavailable/i)).toBeVisible();
  await expect(page.getByRole("button", { name: /Try again/i })).toBeVisible();
});
