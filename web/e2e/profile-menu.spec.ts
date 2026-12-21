import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { expectNoIssues, trackIssues } from "./helpers";

/**
 * User profile control, account page, theme synchronization and RBAC, driven
 * against the real password-mode server so profile data, sessions and cookies
 * come from the actual backend.
 */
const AUTH_PORT = Number(process.env.E2E_AUTH_PORT ?? 8791);
const BASE = `http://127.0.0.1:${AUTH_PORT}`;
const ADMIN_PASSWORD = process.env.E2E_PASSWORD ?? "e2e-dashboard-password";
const USER_PASSWORD = "profile-account-password-123";
const NEW_PASSWORD = "profile-rotated-password-456";

const ACCOUNTS = [
  {
    username: "profile-admin",
    password: USER_PASSWORD,
    role: "admin",
    full_name: "Derek Zacharias",
    email: "derek_zacharias@hotmail.com",
    organization: "",
  },
  {
    username: "profile-operator",
    password: USER_PASSWORD,
    role: "operator",
    full_name: "Dana Scully",
    email: "dana@example.com",
    organization: "X-Files",
  },
  {
    username: "profile-viewer",
    password: USER_PASSWORD,
    role: "viewer",
    full_name: "Victor Viewer",
    email: "victor@example.com",
    organization: "",
  },
  {
    username: "profile-rotate",
    password: USER_PASSWORD,
    role: "operator",
    full_name: "Riley Rotation",
    email: "riley@example.com",
    organization: "",
  },
] as const;

test.describe.configure({ mode: "serial" });

// Usernames are scoped to the browser project so a single server shared by
// multiple projects in one invocation (or a rerun) cannot collide with the
// previous project's password rotation.
let suffix = "";
function accountName(base: string): string {
  return `${base}-${suffix || "chromium"}`;
}

async function login(page: Page, username: string, password: string) {
  await page.goto(BASE + "/login");
  await page.getByLabel("Username").fill(username);
  await page.getByRole("textbox", { name: "Password" }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
}

async function freshContext(browser: Browser, username: string, password: string): Promise<{ ctx: BrowserContext; page: Page }> {
  const ctx = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
  const page = await ctx.newPage();
  await login(page, username, password);
  return { ctx, page };
}

test.beforeAll(async ({ browser }) => {
  suffix = browser.browserType().name();
  const ctx = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
  const admin = await ctx.newPage();
  await login(admin, "admin", ADMIN_PASSWORD);
  for (const account of ACCOUNTS) {
    const res = await admin.request.post(BASE + "/api/users", {
      headers: { Origin: BASE },
      data: { ...account, username: accountName(account.username) },
    });
    expect([200, 409], `create ${account.username}: ${res.status()} ${await res.text()}`).toContain(res.status());
  }
  await ctx.close();
});

test("dropdown shows authenticated identity, keyboard/outside interaction, navigation and synchronized theme", async ({ browser }) => {
  const { ctx, page } = await freshContext(browser, accountName("profile-admin"), USER_PASSWORD);
  const issues = trackIssues(page);

  const trigger = page.getByTestId("profile-menu-trigger");
  await expect(trigger).toContainText("Derek Zacharias");
  await expect(trigger).toHaveAttribute("aria-expanded", "false");

  await trigger.click();
  const menu = page.getByTestId("profile-menu");
  await expect(menu).toBeVisible();
  await expect(menu).toContainText("Derek Zacharias");
  await expect(menu).toContainText("derek_zacharias@hotmail.com");
  await expect(menu).toContainText(/ADMIN\s*·\s*CLANKER GUARD/i);
  await expect(menu.getByRole("menuitem", { name: /Profile & Account/i })).toBeVisible();
  await expect(menu.getByRole("menuitem", { name: /^Settings$/ })).toBeVisible();
  await expect(menu.getByRole("menuitem", { name: /Switch to Dark Mode/i })).toBeVisible();
  await expect(menu.getByRole("menuitem", { name: /Sign Out/i })).toBeVisible();

  // Layout contract from the reference: ~335px panel, inside the viewport, above content.
  const box = await menu.boundingBox();
  expect(box).toBeTruthy();
  expect(Math.abs(box!.width - 335)).toBeLessThanOrEqual(2);
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(1440 + 1);
  const zIndex = await menu.evaluate((el) => Number(getComputedStyle(el).zIndex));
  expect(zIndex).toBeGreaterThanOrEqual(50);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);

  // Clicking the profile button again closes it.
  await trigger.click();
  await expect(menu).toHaveCount(0);

  // Escape closes and returns focus to the trigger.
  await trigger.click();
  await expect(menu).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(menu).toHaveCount(0);
  await expect(trigger).toBeFocused();

  // Clicking outside closes it.
  await trigger.click();
  await expect(menu).toBeVisible();
  await page.getByRole("heading", { level: 1 }).click();
  await expect(menu).toHaveCount(0);

  // Keyboard open and arrow navigation / Escape.
  await trigger.focus();
  await page.keyboard.press("Enter");
  await expect(menu).toBeVisible();
  await expect(menu.getByRole("menuitem", { name: /Profile & Account/i })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(menu.getByRole("menuitem", { name: /^Settings$/ })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toHaveCount(0);
  await expect(trigger).toBeFocused();

  // Both theme controls stay synchronized and persist across reloads.
  await trigger.click();
  await menu.getByRole("menuitem", { name: /Switch to Dark Mode/i }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  expect(await page.evaluate(() => localStorage.getItem("clanker-guard.theme"))).toBe("dark");
  await expect(page.getByRole("button", { name: /Switch to light theme/i })).toBeVisible();
  await trigger.click();
  await expect(menu.getByRole("menuitem", { name: /Switch to Light Mode/i })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: /Switch to light theme/i }).click();
  await expect(page.locator("html")).not.toHaveClass(/dark/);
  expect(await page.evaluate(() => localStorage.getItem("clanker-guard.theme"))).toBe("light");
  await page.reload();
  await expect(page.locator("html")).not.toHaveClass(/dark/);
  await page.getByRole("button", { name: /Switch to dark theme/i }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  await page.reload();
  await expect(page.locator("html")).toHaveClass(/dark/);
  await trigger.click();
  await expect(menu.getByRole("menuitem", { name: /Switch to Light Mode/i })).toBeVisible();
  await page.keyboard.press("Escape");
  // Leave the account in light mode for the remaining checks.
  await page.getByRole("button", { name: /Switch to light theme/i }).click();

  // Navigation closes the menu and reaches the right screen.
  await trigger.click();
  await menu.getByRole("menuitem", { name: /Profile & Account/i }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByRole("heading", { level: 1, name: "Profile & Account" })).toBeVisible();
  await expect(menu).toHaveCount(0);

  await page.goto(BASE + "/");
  await trigger.click();
  await menu.getByRole("menuitem", { name: /^Settings$/ }).click();
  await expect(page).toHaveURL(/\/settings/);
  await expect(page.getByRole("heading", { level: 1, name: "Administration" })).toBeVisible();
  await expect(menu).toHaveCount(0);

  // The reusable control is present on authenticated screens with consistent content.
  for (const path of ["/", "/assets", "/vulnerabilities", "/scans", "/remediation", "/account", "/settings"]) {
    await page.goto(BASE + path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByTestId("profile-menu-trigger")).toContainText("Derek Zacharias");
    await expect(page.getByRole("button", { name: /Switch to (light|dark) theme/i })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  }

  expectNoIssues(issues);
  await ctx.close();
});

test("Profile & Account displays and persists edited personal information", async ({ browser }) => {
  const { ctx, page } = await freshContext(browser, accountName("profile-admin"), USER_PASSWORD);
  const issues = trackIssues(page);
  await page.goto(BASE + "/account");
  await expect(page.getByRole("heading", { level: 1, name: "Profile & Account" })).toBeVisible();
  await expect(page.getByLabel("Full name")).toHaveValue("Derek Zacharias");
  await expect(page.getByLabel("Email address")).toHaveValue("derek_zacharias@hotmail.com");
  await expect(page.getByText("Administrator", { exact: true }).first()).toBeVisible();
  await expect(page.getByText(/Read access/)).toContainText("granted");
  await expect(page.getByText(/Administrator access/)).toContainText("granted");
  await expect(page.getByText("this session")).toBeVisible();

  await page.getByLabel("Full name").fill("Derek Z. Zacharias");
  await page.getByLabel("Organization / tenant").fill("Secure Networks");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Profile saved.")).toBeVisible();
  await expect(page.getByTestId("profile-menu-trigger")).toContainText("Derek Z. Zacharias");

  await page.reload();
  await expect(page.getByTestId("profile-menu-trigger")).toContainText("Derek Z. Zacharias");
  await expect(page.getByLabel("Full name")).toHaveValue("Derek Z. Zacharias");
  await expect(page.getByLabel("Organization / tenant")).toHaveValue("Secure Networks");
  await page.getByTestId("profile-menu-trigger").click();
  await expect(page.getByTestId("profile-menu")).toContainText(/ADMIN\s*·\s*SECURE NETWORKS\s*·\s*CLANKER GUARD/i);
  await page.keyboard.press("Escape");

  // Invalid email is refused and does not wipe the saved value.
  await page.getByLabel("Email address").fill("not-an-email");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("alert")).toContainText(/valid email/i);
  await page.reload();
  await expect(page.getByLabel("Email address")).toHaveValue("derek_zacharias@hotmail.com");

  expectNoIssues(issues);
  await ctx.close();
});

test("non-admin roles keep personal account access without application settings", async ({ browser }) => {
  for (const [baseUsername, role] of [
    ["profile-operator", "operator"],
    ["profile-viewer", "viewer"],
  ] as const) {
    const username = accountName(baseUsername);
    const { ctx, page } = await freshContext(browser, username, USER_PASSWORD);
    const issues = trackIssues(page);
    await page.getByTestId("profile-menu-trigger").click();
    const menu = page.getByTestId("profile-menu");
    await expect(menu).toBeVisible();
    await expect(menu.getByRole("menuitem", { name: /Profile & Account/i })).toBeVisible();
    await expect(menu.getByRole("menuitem", { name: /^Settings$/ })).toHaveCount(0);
    await expect(menu).toContainText(new RegExp(`${role}\\s*·\\s*`, "i"));
    await page.keyboard.press("Escape");

    await page.goto(BASE + "/settings");
    await expect(page.getByRole("heading", { level: 1, name: "Administration" })).toBeVisible();
    await expect(page.getByText(/Administrator role required/i)).toBeVisible();
    await expect(page.getByRole("tab")).toHaveCount(0);
    await page.getByRole("button", { name: /Open Profile & Account/i }).click();
    await expect(page).toHaveURL(/\/account$/);
    await expect(page.getByText(/Read access/)).toContainText("granted");
    if (role === "viewer") {
      await expect(page.getByText(/Write access/)).toContainText("not granted");
      await expect(page.getByText(/Administrator access/)).toContainText("not granted");
    } else {
      await expect(page.getByText(/Write access/)).toContainText("granted");
      await expect(page.getByText(/Administrator access/)).toContainText("not granted");
    }
    expectNoIssues(issues);
    await ctx.close();
  }
});

test("password change rotates sessions and old passwords stop working", async ({ browser }) => {
  const first = await freshContext(browser, accountName("profile-rotate"), USER_PASSWORD);
  const second = await freshContext(browser, accountName("profile-rotate"), USER_PASSWORD);
  await first.page.goto(BASE + "/account");
  await first.page.getByLabel("Current password").fill("wrong-current-password");
  await first.page.getByLabel("New password", { exact: true }).fill(NEW_PASSWORD);
  await first.page.getByLabel("Confirm new password", { exact: true }).fill(NEW_PASSWORD);
  await first.page.getByRole("button", { name: /Change password/i }).click();
  await expect(first.page.getByRole("alert")).toContainText(/current password is incorrect/i);

  await first.page.getByLabel("Current password").fill(USER_PASSWORD);
  await first.page.getByRole("button", { name: /Change password/i }).click();
  await expect(first.page.getByText(/Password changed\. Other sessions were signed out\./).first()).toBeVisible();
  await first.page.reload();
  await expect(first.page.getByRole("heading", { level: 1, name: "Profile & Account" })).toBeVisible();

  // The second browser session was revoked by the rotation.
  await second.page.goto(BASE + "/assets");
  await expect(second.page).toHaveURL(/\/login\?next=/);

  // Old password is rejected; new password signs in.
  const oldLogin = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
  const oldPage = await oldLogin.newPage();
  await oldPage.goto(BASE + "/login");
  await oldPage.getByLabel("Username").fill(accountName("profile-rotate"));
  await oldPage.getByRole("textbox", { name: "Password" }).fill(USER_PASSWORD);
  await oldPage.getByRole("button", { name: "Sign in" }).click();
  await expect(oldPage.getByRole("alert")).toContainText(/invalid username or password/i);
  await oldLogin.close();

  const newLogin = await freshContext(browser, accountName("profile-rotate"), NEW_PASSWORD);
  await expect(newLogin.page.getByRole("heading", { level: 1 })).toBeVisible();

  await first.ctx.close();
  await second.ctx.close();
  await newLogin.ctx.close();
});

test("other sessions can be revoked and Sign Out ends the authenticated session", async ({ browser }) => {
  const first = await freshContext(browser, accountName("profile-viewer"), USER_PASSWORD);
  const second = await freshContext(browser, accountName("profile-viewer"), USER_PASSWORD);
  await first.page.goto(BASE + "/account");
  await expect(first.page.getByRole("button", { name: /Sign out other sessions/i })).toBeEnabled();
  await first.page.getByRole("button", { name: /Sign out other sessions/i }).click();
  await expect(first.page.getByText(/Signed out \d+ other session/i).first()).toBeVisible();

  await second.page.goto(BASE + "/assets");
  await expect(second.page).toHaveURL(/\/login\?next=/);

  // Sign out from the profile menu.
  await first.page.getByTestId("profile-menu-trigger").click();
  const signOutItem = first.page.getByTestId("profile-menu").getByRole("menuitem", { name: /Sign Out/i });
  await expect(signOutItem).toBeVisible();
  // Sign Out is styled in the subtle red danger colour.
  const color = await signOutItem.evaluate((el) => getComputedStyle(el).color);
  expect(color).toMatch(/^rgb\((2[0-9]{2}|1[5-9][0-9]),\s*\d{2,3},\s*\d{2,3}\)$/);
  await signOutItem.click();
  await expect(first.page).toHaveURL(/\/login$/);
  const cookies = await first.ctx.cookies();
  expect(cookies.find((c) => c.name === "guard_session")).toBeFalsy();
  const res = await first.page.request.get(BASE + "/api/overview");
  expect(res.status()).toBe(401);

  // Protected pages cannot be reached after sign-out.
  await first.page.goto(BASE + "/assets");
  await expect(first.page).toHaveURL(/\/login\?next=/);
  await first.ctx.close();
  await second.ctx.close();
});

test("dropdown and account page remain accessible and responsive on tablet and mobile", async ({ browser }) => {
  const { ctx, page } = await freshContext(browser, accountName("profile-admin"), USER_PASSWORD);
  const issues = trackIssues(page);
  await page.goto(BASE + "/");

  for (const viewport of [
    { width: 768, height: 1024 },
    { width: 390, height: 844 },
    { width: 320, height: 568 },
  ]) {
    await page.setViewportSize(viewport);
    await page.getByTestId("profile-menu-trigger").click();
    const menu = page.getByTestId("profile-menu");
    await expect(menu).toBeVisible();
    const box = await menu.boundingBox();
    expect(box).toBeTruthy();
    expect(box!.x).toBeGreaterThanOrEqual(-1);
    expect(box!.x + box!.width).toBeLessThanOrEqual(viewport.width + 1);
    expect(box!.y + box!.height).toBeLessThanOrEqual(viewport.height + 1);
    expect(box!.width).toBeLessThanOrEqual(335);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
    await page.keyboard.press("Escape");
    await expect(menu).toHaveCount(0);
  }

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByTestId("profile-menu-trigger").click();
  const axeMenu = await new AxeBuilder({ page })
    .include('[data-testid="profile-menu"]')
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const badMenu = axeMenu.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(badMenu).toEqual([]);
  await page.keyboard.press("Escape");

  await page.goto(BASE + "/account");
  await expect(page.getByRole("heading", { level: 1, name: "Profile & Account" })).toBeVisible();
  const axePage = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const badPage = axePage.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(badPage).toEqual([]);
  expectNoIssues(issues);
  await ctx.close();
});
