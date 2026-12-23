import { test, expect } from "@playwright/test";
import { trackIssues, expectNoIssues } from "./helpers";

/**
 * Route inventory: every reachable screen must render, be titled, and produce no
 * console errors, page errors or failed requests.
 */
const ROUTES: { path: string; heading: RegExp }[] = [
  { path: "/", heading: /^Overview$|Run your first scan/i },
  { path: "/assets", heading: /^Assets$/i },
  { path: "/assets/openclaw", heading: /openclaw/i },
  { path: "/vulnerabilities", heading: /^Findings$/i },
  { path: "/scans", heading: /^Scans$/i },
  { path: "/scans/new", heading: /^New scan$/i },
  { path: "/reports", heading: /^Scans$/i },
  { path: "/settings", heading: /^Administration$/i },
  { path: "/settings?tab=intelligence", heading: /^Administration$/i },
  { path: "/fleet", heading: /^Fleet$/i },
  { path: "/settings?tab=improvement", heading: /^Administration$/i },
  { path: "/settings?tab=access", heading: /^Administration$/i },
  { path: "/account", heading: /^Profile & Account$/i },
];

for (const route of ROUTES) {
  test(`route ${route.path} renders cleanly`, async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto(route.path);
    await expect(page.getByRole("heading", { level: 1, name: route.heading })).toBeVisible();
    // No crash card, no auth prompt with a valid token.
    await expect(page.getByRole("alert").filter({ hasText: /could not be displayed/i })).toHaveCount(0);
    await expect(page.getByRole("dialog")).toHaveCount(0);
    expectNoIssues(issues);
  });
}

test("unknown route shows a recoverable 404 screen", async ({ page }) => {
  const issues = trackIssues(page);
  await page.goto("/does-not-exist");
  await expect(page.getByRole("heading", { name: /Page not found/i })).toBeVisible();
  await expect(page.getByRole("link", { name: /Back to overview/i })).toBeVisible();
  expectNoIssues(issues);
});

test("sidebar navigation reaches every section", async ({ page }) => {
  await page.goto("/");
  for (const [label, url] of [
    ["Assets", /\/assets$/],
    ["Fleet", /\/fleet$/],
    ["Findings", /\/vulnerabilities/],
    ["Scans", /\/scans$/],
    ["Remediation", /\/remediation/],
    ["Administration", /\/settings/],
    ["Overview", /\/$/],
  ] as const) {
    const group = label === "Administration" ? "Administration" : "Workflow";
    const nav = page.getByRole("navigation", { name: group, exact: true });
    await nav.getByRole("link", { name: label, exact: true }).click();
    await expect(page).toHaveURL(url);
  }
});

test("active navigation item is marked for assistive technology", async ({ page }) => {
  await page.goto("/vulnerabilities");
  await expect(page.getByRole("navigation", { name: /Workflow/i }).getByRole("link", { name: "Findings" })).toHaveAttribute(
    "aria-current",
    "page",
  );
});
