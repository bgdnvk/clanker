import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

/**
 * Role visibility and enforcement in a real browser against the password-mode
 * server. The server is authoritative; the UI must hide admin configuration
 * from non-administrators and the API must refuse their mutations.
 */
const AUTH_PORT = Number(process.env.E2E_AUTH_PORT ?? 8791);
const BASE = `http://127.0.0.1:${AUTH_PORT}`;
const ADMIN_PASSWORD = process.env.E2E_PASSWORD ?? "e2e-dashboard-password";
const USER_PASSWORD = "role-test-password-123";

test.describe.configure({ mode: "serial" });

async function login(page: Page, username: string, password: string) {
  await page.goto(BASE + "/login");
  await page.getByLabel("Username").fill(username);
  await page.getByRole("textbox", { name: "Password" }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
}

async function ensureAccount(admin: Page, username: string, role: string, password: string) {
  const res = await admin.request.post(BASE + "/api/users", {
    headers: { Origin: BASE },
    data: { username, password, role },
  });
  expect([200, 409], `create ${username}: ${res.status()} ${await res.text()}`).toContain(res.status());
}

async function contextFor(browser: Browser, username: string, role: string) {
  const ctx: BrowserContext = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
  const page = await ctx.newPage();
  if (username === "admin") {
    await login(page, "admin", ADMIN_PASSWORD);
  } else {
    const adminCtx = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
    const adminPage = await adminCtx.newPage();
    await login(adminPage, "admin", ADMIN_PASSWORD);
    await ensureAccount(adminPage, username, role, USER_PASSWORD);
    await adminCtx.close();
    await login(page, username, USER_PASSWORD);
  }
  return { ctx, page };
}

test("viewer and operator cannot see or use admin configuration; admin can", async ({ browser }) => {
  const admin = await contextFor(browser, "admin", "admin");
  await ensureAccount(admin.page, "e2e-viewer", "viewer", USER_PASSWORD);
  await ensureAccount(admin.page, "e2e-operator", "operator", USER_PASSWORD);
  // Admin succeeds on an admin configuration mutation.
  const adminPut = await admin.ctx.request.put(BASE + "/api/settings", {
    headers: { Origin: BASE },
    data: { policy: { fail_on: "high", fail_on_kev: false } },
  });
  expect(adminPut.status()).toBe(200);

  for (const [username, role] of [
    ["e2e-viewer", "viewer"],
    ["e2e-operator", "operator"],
  ] as const) {
    const user = await contextFor(browser, username, role);
    await user.page.goto(BASE + "/settings");
    await expect(user.page.getByRole("heading", { level: 1, name: /Administration/i })).toBeVisible();
    // Access/accounts tab is admin-only and must not be rendered.
    await expect(user.page.getByRole("tab", { name: "Access" })).toHaveCount(0);
    // Admin configuration mutations are refused by the server.
    for (const [method, path, body] of [
      ["PUT", "/api/settings", { policy: { fail_on: "low", fail_on_kev: false } }],
      ["PUT", "/api/settings/ai", {}],
      ["PUT", "/api/settings/nvd-key", { api_key: "" }],
      ["PUT", "/api/remediation/policy", {}],
      ["POST", "/api/feeds/update", {}],
    ] as const) {
      const res = await user.ctx.request.fetch(BASE + path, {
        method,
        headers: { Origin: BASE },
        data: body,
      });
      expect(res.status(), `${role} ${method} ${path}`).toBe(403);
    }
    await user.ctx.close();
  }
  await admin.ctx.close();
});
