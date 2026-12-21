import { test, expect } from "@playwright/test";
import {
  apiGet,
  claimEndpointTask,
  endpointReport,
  enrollEndpoint,
  expectNoIssues,
  failEndpointTask,
  reportTaskProgress,
  trackIssues,
  uploadEndpointReport,
} from "./helpers";

async function startEndpointScan(page: import("@playwright/test").Page, host: string) {
  await page.goto("/scans/new");
  await page.getByRole("button", { name: /Endpoint Scan/i }).click();
  await page.getByRole("button", { name: /^Continue$/ }).click();
  await expect(page.getByText(host).first()).toBeVisible();
  await page.getByRole("checkbox", { name: new RegExp(host) }).check();
  await page.getByRole("button", { name: /^Continue$/ }).click();
  await expect(page.getByText(/Endpoint scan/i).first()).toBeVisible();
  await page.getByRole("button", { name: /Start Scan/i }).click();
  await expect(page.getByRole("heading", { name: /Endpoint scan queued/i })).toBeVisible();
}

test.describe("endpoint scan workflow", () => {
  test("queues, runs, completes, reads back and exports an endpoint report", async ({ page }) => {
    const issues = trackIssues(page);
    const endpoint = await enrollEndpoint(page, "e2e-endpoint-done");
    const reportId = `SCAN-E2E-DONE-${endpoint.id}`;
    await startEndpointScan(page, endpoint.host);

    // Queued: the request names the endpoint and says it is waiting.
    await expect(page.getByText(endpoint.host).first()).toBeVisible();
    await expect(page.getByText("queued", { exact: true })).toBeVisible();

    const task = await claimEndpointTask(page, endpoint);
    expect(task.agent_id).toBe(endpoint.id);
    await reportTaskProgress(page, endpoint, task, "inventory", 35);
    // Running: the next poll reports the phase instead of pretending completion.
    await expect(page.getByText(/scanning/i)).toBeVisible({ timeout: 15_000 });

    const report = endpointReport(endpoint.host, reportId, {
      complete: true,
      findings: [{ cve: "CVE-2026-8888", severity: "high" }],
    });
    await uploadEndpointReport(page, endpoint, task, report);

    // Completed: the report id matches the uploaded report and both actions exist.
    await expect(page.getByText(`report ${reportId}`)).toBeVisible({ timeout: 15_000 });
    const findingsButton = page.getByRole("button", { name: "Findings", exact: true });
    await expect(findingsButton).toBeVisible();
    await expect(page.getByRole("button", { name: "Report", exact: true })).toBeVisible();

    await findingsButton.click();
    await expect(page).toHaveURL(new RegExp(`/vulnerabilities\\?asset=${encodeURIComponent(endpoint.host)}`));
    await expect(page.getByText("CVE-2026-8888").first()).toBeVisible();

    // Report readback: the stored report is the one the endpoint uploaded.
    await page.goto(`/reports/${reportId}`);
    await expect(page.getByRole("heading", { level: 1, name: `Report ${reportId}` })).toBeVisible();
    await expect(page.getByText("CVE-2026-8888").first()).toBeVisible();
    await expect(page.getByText(endpoint.host).first()).toBeVisible();

    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "json", exact: true }).click(),
    ]);
    expect(download.suggestedFilename()).toBe(`clanker-guard-${reportId}.json`);
    const stream = await download.createReadStream();
    let body = "";
    for await (const chunk of stream) body += chunk.toString();
    const exported = JSON.parse(body) as { report_id: string; findings: { vulnerability_id: string }[] };
    expect(exported.report_id).toBe(reportId);
    expect(exported.findings.some((f) => f.vulnerability_id === "CVE-2026-8888")).toBeTruthy();
    expectNoIssues(issues);
  });

  test("shows failed status and keeps the partial finding with its incomplete evidence", async ({ page }) => {
    const endpoint = await enrollEndpoint(page, "e2e-endpoint-partial");
    const reportId = `SCAN-E2E-PARTIAL-${endpoint.id}`;
    await startEndpointScan(page, endpoint.host);
    const task = await claimEndpointTask(page, endpoint);
    const report = endpointReport(endpoint.host, reportId, {
      complete: false,
      incompleteReasons: ["the Windows Update Agent did not run, so missing security updates were not assessed"],
      findings: [{ cve: "CVE-2026-7777", severity: "high" }],
    });
    await uploadEndpointReport(page, endpoint, task, report);

    await expect(page.getByText(/incomplete: the Windows Update Agent did not run/i)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("failed", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Findings", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "Report", exact: true }).click();

    await expect(page).toHaveURL(new RegExp(`/reports/${reportId}`));
    await expect(page.getByRole("heading", { level: 1, name: `Report ${reportId}` })).toBeVisible();
    await expect(page.getByText("Assessment incomplete")).toBeVisible();
    await expect(page.getByText(/Windows Update Agent did not run/i)).toBeVisible();
    // A partial report still preserves the positive finding it observed.
    await expect(page.getByText("CVE-2026-7777").first()).toBeVisible();
  });

  test("shows a failed task note without inventing a report", async ({ page }) => {
    const endpoint = await enrollEndpoint(page, "e2e-endpoint-failed");
    await startEndpointScan(page, endpoint.host);
    const task = await claimEndpointTask(page, endpoint);
    await failEndpointTask(page, endpoint, task, "e2e controlled failure");

    await expect(page.getByText("e2e controlled failure")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("failed", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Report", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Findings", exact: true })).toHaveCount(0);
  });

  test("handles an empty complete result and a missing report honestly", async ({ page }) => {
    const endpoint = await enrollEndpoint(page, "e2e-endpoint-empty");
    const reportId = `SCAN-E2E-EMPTY-${endpoint.id}`;
    await startEndpointScan(page, endpoint.host);
    const task = await claimEndpointTask(page, endpoint);
    const report = endpointReport(endpoint.host, reportId, { complete: true, findings: [] });
    await uploadEndpointReport(page, endpoint, task, report);

    await expect(page.getByText(`report ${reportId}`)).toBeVisible({ timeout: 15_000 });
    await page.getByRole("button", { name: "Findings", exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/vulnerabilities\\?asset=${encodeURIComponent(endpoint.host)}`));
    await expect(page.getByText(/No findings match these filters/i)).toBeVisible();

    await page.goto(`/reports/${reportId}`);
    await expect(page.getByText(/No findings were identified within this scan's coverage/i)).toBeVisible();

    await page.goto("/reports/SCAN-DOES-NOT-EXIST");
    await expect(page.getByText(/no stored assessment/i)).toBeVisible();
  });
test("an endpoint scan appears and completes in the scan jobs timeline", async ({ page }) => {
  const endpoint = await enrollEndpoint(page, "e2e-endpoint-job");
  const reportId = `SCAN-E2E-JOB-${endpoint.id}`;
  await startEndpointScan(page, endpoint.host);
  const task = await claimEndpointTask(page, endpoint);
  const report = endpointReport(endpoint.host, reportId, { complete: true, findings: [] });
  await uploadEndpointReport(page, endpoint, task, report);

  const scans = await apiGet<{
    jobs: { id: string; kind: string; status: string; report_id?: string; host?: string }[];
  }>(page, "/api/scans");
  const job = scans.jobs.find((j) => j.id === task.id);
  expect(job, "endpoint task job must appear in /api/scans jobs").toBeTruthy();
  expect(job!.kind).toBe("endpoint");
  expect(job!.status).toBe("completed");
  expect(job!.report_id).toBe(reportId);
  expect(job!.host).toBe(endpoint.host);

  // The Scans page shows the completed job and links to its report.
  await page.goto("/scans");
  await expect(page.getByText(task.id)).toBeVisible();
  await expect(page.getByText("endpoint", { exact: true }).first()).toBeVisible();
  await page.getByRole("row", { name: new RegExp(task.id) }).getByRole("button", { name: /Open report/i }).click();
  await expect(page).toHaveURL(new RegExp(`/reports/${reportId}`));
});

});
