import { test, expect } from "@playwright/test";
import { apiGet, ensurePendingProposal, trackIssues, expectNoIssues } from "./helpers";

type Overview = {
  has_data: boolean;
  metrics: { assets: number; critical: number; high: number; medium: number; low: number; kev: number; actionable: number; needs_investigation: number };
  severity: { key: string; count: number }[];
  priority: { id: string; cve: string; product: string; severity: string; risk_score: number }[];
  coverage: { assessed: number; stale: number; last_scan_at: string };
  improvements_available: number;
  reviewed_findings: number;
};

test.describe("overview", () => {
  test("metrics match the API exactly", async ({ page }) => {
    const issues = trackIssues(page);
    const api = await apiGet<Overview>(page, "/api/overview");
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: /^Overview$/i })).toBeVisible();

    // V2: the asset count lives in the workflow strip's Discover step.
    const discover = page.getByRole("navigation", { name: /Security workflow/ }).getByRole("link", { name: /Discover/ });
    await expect(discover).toContainText(String(api.metrics.assets));
    // V2 has no KEV total tile; the KEV badge on a priority finding is the
    // visible surface of the same number.
    if (api.metrics.kev > 0) {
      await expect(page.getByText("KEV").first()).toBeVisible();
    }

    // Severity legend carries the numbers as text.
    const severityCard = page.locator("section.card", {
      has: page.getByText("Severity mix", { exact: true }),
    });
    for (const row of api.severity) {
      if (row.key === "unknown") continue;
      const label = row.key.charAt(0).toUpperCase() + row.key.slice(1);
      const legend = severityCard.locator("li", { hasText: label }).first();
      await expect(legend).toContainText(String(row.count));
    }
    expectNoIssues(issues);
  });

  test("priority findings are ordered by risk and open the matching finding", async ({ page }) => {
    const api = await apiGet<Overview>(page, "/api/overview");
    await page.goto("/");
    const priority = page.getByRole("link", { name: new RegExp(api.priority[0].cve) });
    await expect(priority).toBeVisible();

    const scores = api.priority.map((p) => p.risk_score);
    expect([...scores].sort((a, b) => b - a)).toEqual(scores);

    await priority.click();
    await expect(page).toHaveURL(new RegExp(`/vulnerabilities\\?q=${encodeURIComponent(api.priority[0].cve).replace(/%/g, "%")}`));
    await expect(page.getByRole("table")).toContainText(api.priority[0].cve);
  });

  test("coverage and limitations are stated, never claimed as 'secure'", async ({ page }) => {
    await page.goto("/");
    // The V2 layout keeps coverage inside a disclosure; it must open and
    // still state the limits in plain English.
    const disclosure = page.getByRole("button", { name: /Coverage and limitations/ });
    await expect(disclosure).toBeVisible();
    await disclosure.click();
    await expect(page.getByText("Latest scan", { exact: true })).toBeVisible();
    await expect(page.getByText(/A completed scan is not proof the environment is secure/i)).toBeVisible();
  });

  test("improvement indicator links to the proposals", async ({ page }) => {
    const pending = await ensurePendingProposal(page);
    expect(pending, "fixture must produce an approvable proposal").toBeTruthy();
    const api = await apiGet<Overview>(page, "/api/overview");
    expect(api.improvements_available).toBeGreaterThan(0);
    await page.goto("/");
    await page.getByRole("link", { name: /Review proposals/i }).click();
    await expect(page).toHaveURL(/settings\?tab=improvement/);
    await expect(page.getByRole("tab", { name: /Continuous improvement/i })).toHaveAttribute("aria-selected", "true");
  });

  test("reloading preserves the view", async ({ page }) => {
    await page.goto("/");
    const before = await page.getByRole("heading", { level: 1 }).textContent();
    await page.reload();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(before ?? "");
  });
});
