import { expect, test } from "@playwright/test";

/**
 * End-to-end checks for the P1 data-preservation flows: ownership edits keep
 * access/service fields, operations saves never wipe an unmentioned secret, and
 * New Scan starts from the saved policy defaults.
 */
const TOKEN = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
const auth = { "X-Guard-Token": TOKEN, "Content-Type": "application/json" };

type AssetRow = { host: string };
type Ownership = {
  asset: string;
  team?: string;
  service?: string;
  mechanism?: string;
  maintenance_window?: string;
  ssh_user?: string;
  ssh_port?: number;
  runbook_url?: string;
};
type Settings = {
  policy: { fail_on: string; fail_on_kev: boolean };
  offline_default: boolean;
  webhook_secret_set?: boolean;
  operations?: Record<string, string>;
};

test.describe.configure({ mode: "serial" });

test("ownership edits preserve access, service and maintenance fields", async ({ page }) => {
  const assetsRes = await page.request.get("/api/assets", { headers: auth });
  expect(assetsRes.ok()).toBeTruthy();
  const assets = (await assetsRes.json()) as { items: AssetRow[] };
  const host = assets.items[0].host;
  const seed = {
    team: "Infrastructure",
    owner: "dana",
    service: "payments",
    environment: "production",
    criticality: "high",
    exposure: "internal",
    contact: "oncall@example.com",
    mechanism: "manual",
    maintenance_window: "Sun 02:00",
    ssh_user: "deploy",
    ssh_port: 2222,
    ssh_host: "host.internal",
    ssh_jump: "bastion",
    runbook_url: "https://wiki.example/runbook",
  };
  const put = await page.request.put(`/api/ownership/${encodeURIComponent(host)}`, { headers: auth, data: seed });
  expect(put.status()).toBe(200);

  await page.goto("/remediation");
  await page.getByRole("tab", { name: /Ownership/ }).click();
  const teamSelect = page.getByLabel(`Team for ${host}`);
  await expect(teamSelect).toBeVisible();
  const [response] = await Promise.all([
    page.waitForResponse((r) => r.url().includes("/api/ownership/") && r.request().method() === "PUT"),
    teamSelect.selectOption("Development"),
  ]);
  expect(response.status()).toBe(200);

  const after = await page.request.get(`/api/ownership/${encodeURIComponent(host)}`, { headers: auth });
  const own = (await after.json()) as Ownership;
  expect(own.team).toBe("Development");
  expect(own.service).toBe("payments");
  expect(own.mechanism).toBe("manual");
  expect(own.maintenance_window).toBe("Sun 02:00");
  expect(own.ssh_user).toBe("deploy");
  expect(own.ssh_port).toBe(2222);
  expect(own.runbook_url).toBe("https://wiki.example/runbook");
});

test("operations save keeps the stored webhook secret unless explicitly cleared", async ({ page }) => {
  const before = await page.request.get("/api/settings", { headers: auth });
  const original = (await before.json()) as Settings;
  try {
    const seed = await page.request.put("/api/settings", {
      headers: auth,
      data: { operations: { "notify.webhook_secret": "e2e-secret-value" } },
    });
    expect(seed.status()).toBe(200);
    const seeded = (await (await page.request.get("/api/settings", { headers: auth })).json()) as Settings;
    expect(seeded.webhook_secret_set).toBe(true);
    expect(JSON.stringify(seeded)).not.toContain("e2e-secret-value");
    expect(JSON.stringify(seeded)).not.toContain("notify.webhook_secret");

    await page.goto("/settings");
    const input = page.locator("#ops-secret");
    await expect(input).toHaveAttribute("placeholder", /saved/);
    const [saveResp] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/settings") && r.request().method() === "PUT"),
      page.getByRole("button", { name: /^Save$/ }).click(),
    ]);
    expect(saveResp.status()).toBe(200);
    const afterSave = (await (await page.request.get("/api/settings", { headers: auth })).json()) as Settings;
    expect(afterSave.webhook_secret_set).toBe(true);

    await page.getByLabel("Clear saved webhook signing secret").check();
    const [clearResp] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/settings") && r.request().method() === "PUT"),
      page.getByRole("button", { name: /^Save$/ }).click(),
    ]);
    expect(clearResp.status()).toBe(200);
    const cleared = (await (await page.request.get("/api/settings", { headers: auth })).json()) as Settings;
    expect(cleared.webhook_secret_set).toBe(false);
  } finally {
    await page.request.put("/api/settings", {
      headers: auth,
      data: {
        policy: original.policy,
        offline_default: original.offline_default,
        clear_webhook_secret: true,
      },
    });
  }
});

test("New Scan starts from the saved offline and failure-policy defaults", async ({ page }) => {
  const before = await page.request.get("/api/settings", { headers: auth });
  const original = (await before.json()) as Settings;
  try {
    await page.request.put("/api/settings", {
      headers: auth,
      data: { policy: { fail_on: "medium", fail_on_kev: true }, offline_default: true },
    });
    const loaded = page.waitForResponse((r) => r.url().endsWith("/api/settings") && r.request().method() === "GET");
    await page.goto("/scans/new");
    await loaded;
    await page.getByRole("button", { name: /^Continue$/ }).click();
    await expect(page.getByLabel(/Use cached intelligence only/i)).toBeChecked();
    await expect(page.getByLabel(/Failure threshold/i)).toHaveValue("medium");
    await expect(page.getByRole("switch", { name: /known-exploited.*finding is actionable/i })).toHaveAttribute(
      "aria-checked",
      "true",
    );
  } finally {
    await page.request.put("/api/settings", {
      headers: auth,
      data: {
        policy: original.policy,
        offline_default: original.offline_default,
      },
    });
  }
});
