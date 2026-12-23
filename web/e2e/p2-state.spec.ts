import { test, expect } from "@playwright/test";
import { apiGet, enrollEndpoint } from "./helpers";

test.describe("P2 state consistency", () => {
  test("findings filters survive reload and clear through the URL", async ({ page }) => {
    await page.goto("/vulnerabilities?q=CVE-2023-48795&severity=medium&asset=openclaw&applicability=confirmed_applicability");
    await expect(page.getByRole("table", { name: /Vulnerability findings/i })).toBeVisible();
    await expect(page.getByText("CVE-2023-48795").first()).toBeVisible();
    await page.reload();
    await expect(page.getByText("CVE-2023-48795").first()).toBeVisible();
    expect(page.url()).toContain("severity=medium");
    expect(page.url()).toContain("asset=openclaw");

    await page.getByRole("button", { name: /^Filters/ }).click();
    await page.getByRole("button", { name: /^Clear$/ }).click();
    await expect.poll(() => new URL(page.url()).search).toBe("");
    await expect(page.getByText("CVE-2026-0001").first()).toBeVisible();
  });

  test("settings tabs are written to and restored from the URL", async ({ page }) => {
    await page.goto("/settings?tab=intelligence");
    await expect(page.getByRole("tab", { name: "Intelligence" })).toHaveAttribute("aria-selected", "true");
    await page.getByRole("tab", { name: "General", exact: true }).click();
    await expect.poll(() => new URL(page.url()).search).toBe("");
    await expect(page.getByText("Assessment policy")).toBeVisible();
    await page.reload();
    await expect(page.getByText("Assessment policy")).toBeVisible();

    await page.getByRole("tab", { name: "Intelligence" }).click();
    await expect.poll(() => new URL(page.url()).search).toBe("?tab=intelligence");
    await page.reload();
    await expect(page.getByRole("tab", { name: "Intelligence" })).toHaveAttribute("aria-selected", "true");
  });

  test("Fleet is a top-level screen and the old settings tab redirects", async ({ page }) => {
    await page.goto("/fleet");
    await expect(page.getByRole("heading", { level: 1, name: "Fleet" })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workflow", exact: true });
    await expect(nav.getByRole("link", { name: "Fleet", exact: true })).toHaveAttribute("aria-current", "page");
    await page.goto("/settings?tab=agents");
    await expect(page).toHaveURL(/\/fleet$/);
    await expect(page.getByRole("heading", { level: 1, name: "Fleet" })).toBeVisible();
  });

  test("remediation tabs and overdue filter survive reload", async ({ page }) => {
    await page.goto("/remediation?tab=upgrades&overdue=1");
    await expect(page.getByRole("tab", { name: /By upgrade/ })).toHaveAttribute("aria-selected", "true");
    await expect(page.getByRole("button", { name: /Overdue only/ })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("tab", { name: /By upgrade/ })).toHaveAttribute("aria-selected", "true");
    await expect(page.getByRole("button", { name: /Overdue only/ })).toBeVisible();
    await page.getByRole("tab", { name: /^Queue/ }).click();
    await expect.poll(() => new URL(page.url()).search).not.toContain("tab=upgrades");
  });

  test("revoking an endpoint requires a confirmation naming the target", async ({ page }) => {
    const endpoint = await enrollEndpoint(page, "e2e-confirm-endpoint");
    await page.goto("/fleet");
    const row = page.getByRole("row", { name: new RegExp(endpoint.host) });
    await expect(row).toBeVisible();
    await row.getByRole("button", { name: /^Revoke$/ }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText(new RegExp(endpoint.host))).toBeVisible();
    await expect(dialog.getByText(/invalidates this endpoint/i)).toBeVisible();
    // Cancelling leaves the endpoint active.
    await dialog.getByRole("button", { name: /^Cancel$/ }).click();
    await expect(row.getByRole("button", { name: /^Revoke$/ })).toBeVisible();
    await row.getByRole("button", { name: /^Revoke$/ }).click();
    await page.getByRole("dialog").getByRole("button", { name: /Revoke endpoint/ }).click();
    await expect(row.getByText(/revoked/i).first()).toBeVisible();
    // Clean up the disposable endpoint through the confirmed Remove action.
    await row.getByRole("button", { name: /^Remove$/ }).click();
    await page.getByRole("dialog").getByRole("button", { name: /Remove endpoint/ }).click();
    await expect(page.getByRole("row", { name: new RegExp(endpoint.host) })).toHaveCount(0);
  });

  test("overview shows an explicit error instead of zero counts when remediation fails", async ({ page }) => {
    await page.route("**/api/remediation/summary", (route) => route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "remediation store offline", code: "unavailable" }) }));
    await page.goto("/");
    await expect(page.getByText(/Some overview data could not be loaded/i)).toBeVisible();
    await expect(page.getByText(/remediation store offline/i).first()).toBeVisible();
    await expect(page.getByText(/unknown \(—\), not zero/i)).toBeVisible();
  });
});
