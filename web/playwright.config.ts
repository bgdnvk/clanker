import { defineConfig, devices } from "@playwright/test";

const PORT = Number(process.env.E2E_PORT ?? 8789);
const TOKEN = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
const BASE_URL = `http://127.0.0.1:${PORT}`;
// A second server runs in password mode so the sign-in screen is exercised in a
// real browser, not only in jsdom.
const AUTH_PORT = Number(process.env.E2E_AUTH_PORT ?? 8791);
const AUTH_PASSWORD = process.env.E2E_PASSWORD ?? "e2e-dashboard-password";

/**
 * E2E configuration.
 *
 * The server runs against a disposable copy of the cache and the token is
 * injected as localStorage, so the suite exercises the real auth path without
 * touching the developer's data.
 */
export default defineConfig({
  testDir: "./e2e",
  outputDir: "./.e2e/artifacts",
  timeout: 45_000,
  expect: { timeout: 10_000 },
  // One worker: the suite mutates one database (feedback, approvals, scans).
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [["list"], ["html", { outputFolder: "./.e2e/report", open: "never" }]],
  use: {
    baseURL: BASE_URL,
    // The browser no longer persists the admin token in localStorage. The E2E
    // token-mode server authenticates the seeded suite through a request header
    // (the same X-Guard-Token automation path); auth.spec clears this header to
    // exercise the real first-time unlock dialog.
    extraHTTPHeaders: { "X-Guard-Token": TOKEN },
    storageState: { cookies: [], origins: [{ origin: BASE_URL, localStorage: [] }] },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    // Traces/screenshots retain failures without Firefox's video recorder adding
    // memory pressure that has crashed the renderer during axe scans on CI.
    video: "off",
    actionTimeout: 10_000,
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } },
    { name: "webkit", use: { ...devices["Desktop Safari"], viewport: { width: 1440, height: 900 } } },
    // Firefox headless on GitHub runners occasionally reports "frame.evaluate:
    // Page crashed" during the heavy asset-detail axe scan. It is a renderer
    // crash, not an assertion failure, so allow one retry on CI only with the
    // failure trace/screenshot preserved. WebKit remains at zero retries.
    { name: "firefox", use: { ...devices["Desktop Firefox"], viewport: { width: 1440, height: 900 } }, retries: process.env.CI ? 1 : 0 },
  ],
  webServer: [
    {
      command: "bash e2e/start-server.sh",
      url: `${BASE_URL}/api/health`,
      reuseExistingServer: false,
      timeout: 60_000,
      stdout: "pipe",
      stderr: "pipe",
      env: { CLANKER_GUARD_TOKEN: TOKEN, E2E_PORT: String(PORT) },
    },
    {
      command: "bash e2e/start-server.sh",
      url: `http://127.0.0.1:${AUTH_PORT}/api/health`,
      reuseExistingServer: false,
      timeout: 60_000,
      stdout: "pipe",
      stderr: "pipe",
      env: {
        CLANKER_GUARD_TOKEN: "",
        E2E_MODE: "password",
        E2E_PASSWORD: AUTH_PASSWORD,
        E2E_PORT: String(AUTH_PORT),
      },
    },
  ],
});
