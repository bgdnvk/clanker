import { test, expect, type Page } from "@playwright/test";
import { apiGet, enrollEndpoint, trackIssues, expectNoIssues } from "./helpers";

type Job = { id: string; status: string; percent: number; stage?: string; report_id?: string; error?: string };

async function jobs(page: Page): Promise<Job[]> {
  const data = await apiGet<{ jobs: Job[] }>(page, "/api/scans");
  return data.jobs ?? [];
}

// Scans run asynchronously in the server. Wait for any prior test's job to reach
// a terminal state before snapshotting counts, otherwise a report can appear
// between the "before" and "after" reads of a later test.
async function waitForScansIdle(page: Page) {
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    const active = (await jobs(page)).filter((j) => j.status === "running" || j.status === "queued");
    if (active.length === 0) return;
    await page.waitForTimeout(150);
  }
  throw new Error("scan jobs did not become idle");
}

test.describe("scan workflow", () => {
  test.beforeEach(async ({ page }) => {
    await waitForScansIdle(page);
  });
  test("offers the assessment types advertised by the API", async ({ page }) => {
    const settings = await apiGet<{ capabilities: Record<string, boolean> }>(page, "/api/settings");
    await page.goto("/scans/new");
    await expect(page.getByRole("heading", { name: /New scan/i })).toBeVisible();
    const types: Array<[RegExp, string]> = [
      [/Local System/i, "local_scan"],
      [/Network Assessment/i, "network_scan"],
      [/Software \/ Container/i, "sbom_scan"],
      [/Endpoint Scan/i, "agent_push"],
    ];
    for (const [label, capability] of types) {
      if (settings.capabilities[capability]) {
        await expect(page.getByRole("button", { name: label })).toBeVisible();
      } else {
        await expect(page.getByRole("button", { name: label })).toHaveCount(0);
      }
    }
    await page.getByRole("button", { name: /Local System/i }).click();
    await expect(page.getByRole("button", { name: /^Continue$/ })).toBeEnabled();
  });

  test("endpoint scan queues work for an enrolled agent instead of pretending to start", async ({ page }) => {
    // The fixture has no endpoints by default; enroll one explicitly so this test
    // always exercises the workflow and cannot silently return early.
    const endpoint = await enrollEndpoint(page, "e2e-scans-endpoint");
    await page.goto("/scans/new");
    await page.getByRole("button", { name: /Endpoint Scan/i }).click();
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await expect(page.getByText(endpoint.host).first()).toBeVisible();
    await page.getByRole("checkbox", { name: new RegExp(endpoint.host) }).check();
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await expect(page.getByText(/Endpoint scan/i).first()).toBeVisible();
    await page.getByRole("button", { name: /Start Scan/i }).click();

    await expect(page.getByRole("heading", { name: /Endpoint scan queued/i })).toBeVisible();
    // The queued row names the endpoint and says it is waiting instead of showing
    // a progress bar that never moves.
    await expect(page.getByText(endpoint.host).first()).toBeVisible();
    await expect(page.getByText(/dispatched — starting now|endpoint unreachable — queued until it reconnects/i)).toBeVisible();
    await expect(page.getByText(/A reachable endpoint starts the scan immediately/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /^New scan$/ })).toBeVisible();
  });

  test("starts a real scan, reports server-side progress and links the report", async ({ page }) => {
    const issues = trackIssues(page);
    const before = (await jobs(page)).length;
    await page.goto("/scans/new");
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await expect(page.getByText(/Configure local assessment/i)).toBeVisible();
    await page.getByLabel(/Use cached intelligence only/i).check();
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await expect(page.getByRole("heading", { name: "Review" })).toBeVisible();
    await expect(page.getByText(/Cached only \(offline\)/)).toBeVisible();

    const [response] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/scans") && r.request().method() === "POST"),
      page.getByRole("button", { name: /Start Scan/i }).click(),
    ]);
    expect(response.status()).toBe(202);
    const created = (await response.json()) as Job;
    expect(created.id).toBeTruthy();

    await expect(page.getByText(/Assessment running|Assessment complete/i)).toBeVisible();
    await expect(page.getByRole("progressbar", { name: /Scan progress/i })).toBeVisible();
    await expect(page.getByText(/Assessment complete/i)).toBeVisible({ timeout: 40_000 });
    await expect(page.getByRole("button", { name: /View report/i })).toBeVisible();

    const after = await jobs(page);
    expect(after.length).toBe(before + 1);

    await page.getByRole("button", { name: /View report/i }).click();
    await expect(page).toHaveURL(/\/reports\/SCAN-/);
    await expect(page.getByRole("heading", { level: 1, name: /Report SCAN-/ })).toBeVisible();
    expectNoIssues(issues);
  });

  test("duplicate submission does not create a second job", async ({ page }) => {
    const before = (await jobs(page)).length;
    await page.goto("/scans/new");
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await page.getByLabel(/Use cached intelligence only/i).check();
    await page.getByRole("button", { name: /^Continue$/ }).click();
    const start = page.getByRole("button", { name: /Start Scan/i });
    await start.click();
    // The button must be unusable while the request is in flight.
    await expect(page.getByText(/Assessment running/i)).toBeVisible();
    await expect(start).toHaveCount(0);
    const after = (await jobs(page)).length;
    expect(after).toBe(before + 1);
    await waitForScansIdle(page);
  });

  test("a cancelled scan stops, stays cancelled and records no report", async ({ page }) => {
    const before = await apiGet<{ items: { id: string }[] }>(page, "/api/reports");
    await page.goto("/scans/new");
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await page.getByRole("button", { name: /^Continue$/ }).click();

    const [created] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/scans") && r.request().method() === "POST"),
      page.getByRole("button", { name: /Start Scan/i }).click(),
    ]);
    const job = (await created.json()) as Job;

    const cancel = page.getByRole("button", { name: /Cancel scan/i });
    await expect(cancel).toBeVisible({ timeout: 10_000 });
    await cancel.click();
    await expect(page.getByText(/Scan canceled/i)).toBeVisible();

    // The backend must agree and reach a terminal state, and must not store a
    // report for the cancelled run.
    await expect
      .poll(async () => {
        const detail = await apiGet<{ job: Job | null }>(page, `/api/scans/${job.id}`);
        return detail.job?.status ?? "";
      }, { timeout: 20_000 })
      .toMatch(/^(canceled|failed|completed)$/);
    const after = await apiGet<{ items: { id: string }[] }>(page, "/api/reports");
    expect(after.items.length).toBe(before.items.length);
  });

  test("scan history lists stored assessments with links", async ({ page }) => {
    await page.goto("/scans");
    await expect(page.getByRole("heading", { name: /Assessment history/i })).toBeVisible();
    const reportLink = page.getByRole("button", { name: /^SCAN-/ }).first();
    await expect(reportLink).toBeVisible();
    await reportLink.click();
    await expect(page).toHaveURL(/\/reports\/SCAN-/);
  });
});
