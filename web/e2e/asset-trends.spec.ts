import { test, expect, type Page } from "@playwright/test";
import { apiGet, expectNoIssues, trackIssues } from "./helpers";

type TrendPoint = {
  scan_id: string;
  completed_at: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  newly_detected: number | null;
  remediated: number | null;
  reopened: number | null;
  net_change: number | null;
};

type TrendResponse = {
  asset: string;
  range: string;
  points: TrendPoint[];
  summary: {
    current_total: number;
    period_start_total: number;
    net_change: number;
    percent_change: number | null;
    newly_detected: number | null;
    remediated: number | null;
    reopened: number | null;
    trend: string;
  } | null;
  available: { total_snapshots: number };
};

async function openAssetFromList(page: Page, host: string) {
  await page.goto("/assets");
  await page.getByRole("link", { name: host, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/assets/${host}$`));
  await expect(page.getByRole("heading", { name: host })).toBeVisible();
}

test.describe("asset vulnerability trends", () => {
  test("navigates from Assets, renders accurate history, ranges, series toggles, tooltip and report link", async ({ page }) => {
    const issues = trackIssues(page);
    const apiAll = await apiGet<TrendResponse>(page, "/api/assets/openclaw/vulnerability-trends?range=all");
    expect(apiAll.points.length).toBeGreaterThan(1);

    await openAssetFromList(page, "openclaw");
    await expect(page.getByRole("heading", { name: /Vulnerability Trends/i })).toBeVisible();
    await expect(page.getByRole("button", { name: "Last 30 days" })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible({ timeout: 15_000 });

    // Default range must match the API's default range summary.
    const api30 = await apiGet<TrendResponse>(page, "/api/assets/openclaw/vulnerability-trends?range=30d");
    if (api30.summary) {
      await expect(page.getByText(String(api30.summary.current_total)).first()).toBeVisible();
    }

    // Change date range and verify historical points match the API.
    await page.getByRole("button", { name: "Last 90 days" }).click();
    await expect(page.getByRole("button", { name: "Last 90 days" })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByRole("button", { name: "Last 30 days" })).toHaveAttribute("aria-pressed", "false");
    await expect(page.getByTestId("trend-scan-point")).toHaveCount(apiAll.points.length);
    await expect(page.getByText(String(apiAll.points[apiAll.points.length - 1].total)).first()).toBeVisible();
    await expect(page.getByText(/since the start of the range|No net change/i).first()).toBeVisible();

    // Series legend toggles individual severity lines.
    const criticalButton = page.getByRole("button", { name: "Critical", exact: true });
    await expect(criticalButton).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator('path[data-series="critical"]')).toHaveCount(1);
    await criticalButton.click();
    await expect(criticalButton).toHaveAttribute("aria-pressed", "false");
    await expect(page.locator('path[data-series="critical"]')).toHaveCount(0);
    await criticalButton.click();
    await expect(page.locator('path[data-series="critical"]')).toHaveCount(1);
    // The fixture includes a historical informational finding, so the optional series is present.
    await expect(page.getByRole("button", { name: "Informational", exact: true })).toBeVisible();

    // Tooltip on the latest point shows counts and lifecycle changes.
    const points = page.getByTestId("trend-scan-point");
    await points.last().hover();
    const tooltip = page.getByRole("tooltip");
    await expect(tooltip).toBeVisible();
    await expect(tooltip).toContainText("Total");
    await expect(tooltip).toContainText("Critical");
    await expect(tooltip).toContainText("High");
    await expect(tooltip).toContainText("Medium");
    await expect(tooltip).toContainText("Low");
    await expect(tooltip).toContainText("Newly detected");
    await expect(tooltip).toContainText("Remediated");
    await expect(tooltip).toContainText("Reopened");
    await expect(tooltip).toContainText("Net change");
    await expect(tooltip).toContainText("SCAN-ubuntu-report");

    // Historical reopen point surfaces its reopened count (Nov 24 snapshot).
    const historyPoint = apiAll.points.findIndex((p) => (p.reopened ?? 0) > 0);
    expect(historyPoint).toBeGreaterThanOrEqual(0);
    await points.nth(historyPoint).hover();
    await expect(page.getByRole("tooltip")).toContainText("Reopened");

    // Clicking a point navigates to the corresponding historical scan report.
    await points.last().click();
    await expect(page).toHaveURL(/\/reports\/SCAN-ubuntu-report$/);
    await expect(page.getByRole("heading", { level: 1, name: /Report SCAN-ubuntu-report/ })).toBeVisible();

    // The chart uses the same theme severity token as the Overview severity chart.
    await page.goto("/assets/openclaw");
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible({ timeout: 15_000 });
    const colors = await page.evaluate(() => {
      const probe = document.createElement("div");
      probe.style.background = "var(--ring-critical)";
      document.body.appendChild(probe);
      const expected = getComputedStyle(probe).backgroundColor;
      probe.remove();
      const dot = document.querySelector('button[data-series="critical"] span');
      const path = document.querySelector('path[data-series="critical"]');
      return {
        expected,
        dot: dot ? getComputedStyle(dot).backgroundColor : "",
        path: path ? getComputedStyle(path).stroke : "",
      };
    });
    expect(colors.dot).toBe(colors.expected);
    expect(colors.path).toBe(colors.expected);
    expectNoIssues(issues);
  });

  test("handles empty ranges, single-scan assets, zero vulnerabilities, loading and API failures", async ({ page }) => {
    await page.goto("/assets/openclaw");
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible({ timeout: 15_000 });

    // Empty selected range offers a route back to all history.
    await page.getByRole("button", { name: "Last 7 days" }).click();
    await expect(page.getByText(/No completed scans in this range/i)).toBeVisible();
    await expect(page.getByRole("button", { name: "Show all time" })).toBeVisible();
    await page.getByRole("button", { name: "Show all time" }).click();
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible();

    // Zero-vulnerability asset still renders its assessment and says so.
    await page.goto("/assets/guard-desktop");
    await expect(page.getByRole("heading", { name: /Vulnerability Trends/i })).toBeVisible();
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(/No vulnerabilities were detected/i)).toBeVisible();
    await expect(page.getByText(/Only one completed scan/i)).toBeVisible();

    // Loading state when the trend request is slow.
    await page.route("**/api/assets/openclaw/vulnerability-trends*", async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 600));
      await route.continue();
    });
    await page.goto("/assets/openclaw");
    await expect(page.getByText(/Loading vulnerability trends/i)).toBeVisible();
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible({ timeout: 15_000 });
    await page.unroute("**/api/assets/openclaw/vulnerability-trends*");

    // Empty state when no completed assessments exist for an asset.
    await page.route("**/api/assets/openclaw/vulnerability-trends*", (route) =>
      route.fulfill({
        json: { asset: "openclaw", range: "30d", points: [], summary: null, available: { total_snapshots: 0 } },
      }),
    );
    await page.goto("/assets/openclaw");
    await expect(page.getByText(/No completed scans yet/i)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByRole("heading", { name: /Vulnerability Trends/i })).toBeVisible();
    await page.unroute("**/api/assets/openclaw/vulnerability-trends*");

    // API failure is recoverable and keeps the rest of the asset page usable.
    await page.route("**/api/assets/openclaw/vulnerability-trends*", (route) =>
      route.fulfill({ status: 500, json: { error: "trend backend unavailable", code: "trend_error" } }),
    );
    await page.goto("/assets/openclaw");
    await expect(page.getByText(/Could not load vulnerability trends/i)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByRole("heading", { name: /Findings on this asset/i })).toBeVisible();
    await page.unroute("**/api/assets/openclaw/vulnerability-trends*");
  });

  test("chart stays readable without horizontal overflow on a mobile viewport", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const issues = trackIssues(page);
    await page.goto("/assets/openclaw");
    await expect(page.getByRole("heading", { name: /Vulnerability Trends/i })).toBeVisible();
    await expect(page.getByTestId("vulnerability-trend-chart")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByRole("button", { name: "Last 30 days" })).toBeVisible();
    await expect(page.getByRole("button", { name: "All time" })).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
    const svg = page.locator('[data-testid="vulnerability-trend-chart"] svg');
    const box = await svg.boundingBox();
    expect(box?.width ?? 0).toBeGreaterThan(200);
    expect(box?.height ?? 0).toBeGreaterThan(150);
    expectNoIssues(issues);
  });
});
