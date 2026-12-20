import { test, expect } from "@playwright/test";
import { apiGet, trackIssues, expectNoIssues } from "./helpers";

const GITLAB_CONFIG = {
  provider: "gitlab", enabled: false, url: "", project_id: 0, labels: [], assignee: "",
  timeout_seconds: 15, allow_insecure_http: false, token_set: false, token_source: "file",
  ready: false, blocked: "GitLab ticketing is disabled.", verified_at: null, verify_ok: false,
  verify_note: "", config_file: "/tmp/gitlab.json",
};
const GITHUB_CONFIG = {
  provider: "github", enabled: true, url: "https://api.github.com", repository: "acme/app",
  project_id: 0, labels: ["security"], assignee: "", timeout_seconds: 15, allow_insecure_http: false,
  token_set: true, token_source: "file", ready: true, blocked: "", verified_at: null,
  verify_ok: false, verify_note: "", config_file: "/tmp/github.json",
};
const TICKET = {
  id: "TKT-GH-1", finding_key: "fk", asset: "web01", vulnerability_id: "CVE-2026-0001",
  provider: "github", integration_id: "github", target_id: "acme/app", external_number: 7,
  external_url: "https://github.com/acme/app/issues/7", project_id: 42, project_path: "acme/app",
  issue_iid: 7, issue_url: "https://github.com/acme/app/issues/7", title: "Fixture ticket",
  state: "opened", created_at: "2026-11-28T12:00:00Z", pending: false,
};

test.describe("provider-neutral ticketing", () => {
  test("configures GitHub and tests the connection without exposing the token", async ({ page }) => {
    const calls: { url: string; method: string; body?: string }[] = [];
    await page.route("**/api/integrations/ticketing/**", async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const path = url.pathname;
      const method = req.method();
      calls.push({ url: path, method, body: req.postData() ?? undefined });
      if (path === "/api/integrations/ticketing/providers") {
        return route.fulfill({ json: { items: [
          { id: "gitlab", name: "GitLab", capabilities: {}, ready: false, blocked: "GitLab ticketing is disabled." },
          { id: "github", name: "GitHub Issues", capabilities: {}, ready: true, blocked: "" },
        ], total: 2 } });
      }
      if (path === "/api/integrations/ticketing/gitlab" && method === "GET") return route.fulfill({ json: GITLAB_CONFIG });
      if (path === "/api/integrations/ticketing/github" && method === "GET") return route.fulfill({ json: GITHUB_CONFIG });
      if (path === "/api/integrations/ticketing/github" && method === "PUT") return route.fulfill({ json: GITHUB_CONFIG });
      if (path === "/api/integrations/ticketing/github/test") {
        return route.fulfill({ json: {
          ok: true, version: "GitHub API", user: "guard-bot", can_create_issues: true,
          checks: [
            { name: "Server reachable and authenticated", ok: true, detail: "GitHub API" },
            { name: "Access token identifies a user", ok: true, detail: "@guard-bot" },
            { name: "Destination repository is readable", ok: true, detail: "acme/app" },
            { name: "Issues are enabled in the repository", ok: true },
            { name: "Token may create issues", ok: true },
          ],
          summary: "Connected and authenticated. Permissions look sufficient; no issue was created.",
        } });
      }
      if (path === "/api/integrations/ticketing/github/projects") {
        return route.fulfill({ json: { items: [{ id: 42, name: "app", path_with_namespace: "acme/app", web_url: "https://github.com/acme/app", issues_enabled: true }], total: 1 } });
      }
      if (path === "/api/integrations/ticketing/github/users") return route.fulfill({ json: { items: [{ id: 7, username: "alice", name: "Alice" }], total: 1 } });
      return route.fulfill({ json: {} });
    });
    const issues = trackIssues(page);
    await page.goto("/settings?tab=integrations");
    await expect(page.getByText("Ticketing integrations")).toBeVisible();
    await page.getByLabel("Provider").selectOption("github");
    await expect(page.getByLabel("GitHub API URL")).toHaveValue("https://api.github.com");
    await page.getByRole("button", { name: /Test connection/ }).click();
    await expect(page.getByText(/no issue was created/i)).toBeVisible();
    await expect(page.getByText("Destination repository is readable")).toBeVisible();
    await page.getByRole("button", { name: /^Save$/ }).click();
    await expect(page.getByText(/Saved\. Ticketing is ready/)).toBeVisible();
    const put = calls.find((c) => c.url === "/api/integrations/ticketing/github" && c.method === "PUT");
    expect(put).toBeDefined();
    const body = JSON.parse(String(put?.body));
    expect(body.repository).toBe("acme/app");
    expect(body.token).toBeUndefined();
    expectNoIssues(issues);
  });

  test("creates a ticket from a finding and opens the linked tracker issue", async ({ page }) => {
    const finding = await apiGet<{ items: { id: string }[]; total: number }>(page, "/api/vulnerabilities?limit=1");
    expect(finding.items.length).toBeGreaterThan(0);
    const calls: { url: string; method: string; body?: string }[] = [];
    await page.route("**/api/integrations/ticketing/**", async (route) => {
      const req = route.request();
      const path = new URL(req.url()).pathname;
      const method = req.method();
      calls.push({ url: path, method, body: req.postData() ?? undefined });
      if (path === "/api/integrations/ticketing/providers") {
        return route.fulfill({ json: { items: [{ id: "github", name: "GitHub Issues", capabilities: {}, ready: true, blocked: "" }], total: 1 } });
      }
      if (path === "/api/integrations/ticketing/github" && method === "GET") return route.fulfill({ json: GITHUB_CONFIG });
      if (path === "/api/integrations/ticketing/github/projects") {
        return route.fulfill({ json: { items: [{ id: 42, name: "app", path_with_namespace: "acme/app", web_url: "https://github.com/acme/app", issues_enabled: true }], total: 1 } });
      }
      if (path === "/api/integrations/ticketing/github/users") return route.fulfill({ json: { items: [{ id: 7, username: "alice", name: "Alice" }], total: 1 } });
      if (path === "/api/integrations/ticketing/github/preview") {
        return route.fulfill({ json: {
          provider: "github", title: "GitHub ticket", description: "body", labels: ["security"],
          label_field: "security", project_id: 0, repository: "acme/app", target_id: "acme/app", finding_key: "fk",
        } });
      }
      if (path === "/api/integrations/ticketing/github/tickets" && method === "POST") {
        return route.fulfill({ json: { ticket: { ...TICKET, last_synced_at: "2026-11-28T12:00:00Z" }, created: true, reused: false, message: "Created issue #7 in acme/app" } });
      }
      if (path.endsWith("/refresh") && method === "POST") {
        return route.fulfill({ json: { ticket: { ...TICKET, last_synced_at: "2026-11-28T12:00:00Z" } } });
      }
      return route.fulfill({ json: {} });
    });
    await page.goto("/vulnerabilities");
    await page.locator("tbody tr").first().click();
    await expect(page.getByRole("button", { name: /Create Ticket/ })).toBeVisible();
    await page.getByRole("button", { name: /Create Ticket/ }).click();
    await expect(page.getByLabel("Title")).toHaveValue("GitHub ticket");
    await page.getByRole("button", { name: /^Create Ticket$/ }).click();
    const link = page.getByRole("link", { name: /View ticket #7/ });
    await expect(link).toHaveAttribute("href", TICKET.external_url);
    const post = calls.find((c) => c.url === "/api/integrations/ticketing/github/tickets" && c.method === "POST");
    const body = JSON.parse(String(post?.body));
    expect(body.repository).toBe("acme/app");
    expect(body.finding_id).toBe(finding.items[0].id);
  });
});
