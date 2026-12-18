import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { TicketingSettings } from "../components/TicketingSettings";
import { TicketPanel } from "../components/TicketPanel";
import { ToastProvider } from "../components/ui/Toast";

const GH_CONFIG = {
  provider: "github",
  enabled: true,
  url: "https://api.github.com",
  repository: "acme/app",
  project_id: 0,
  labels: ["security"],
  assignee: "",
  timeout_seconds: 15,
  allow_insecure_http: false,
  token_set: true,
  token_source: "file" as const,
  ready: true,
  blocked: "",
  verified_at: null,
  verify_ok: false,
  verify_note: "",
  config_file: "/tmp/github.json",
};
const TICKET = {
  id: "TKT-GH-1", finding_key: "fk1", asset: "web01", vulnerability_id: "CVE-2026-1",
  provider: "github", integration_id: "github", target_id: "acme/app",
  external_number: 7, external_url: "https://github.com/acme/app/issues/7",
  project_id: 42, issue_iid: 7, issue_url: "https://github.com/acme/app/issues/7",
  title: "ticket", state: "opened", created_at: "2026-11-15T18:00:00Z", pending: false,
};
type Call = { url: string; method: string; body?: string };

function mockGitHubFetch() {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const body = typeof init?.body === "string" ? init.body : undefined;
    calls.push({ url, method, body });
    if (url === "/api/integrations/ticketing/providers") {
      return new Response(JSON.stringify({ items: [
        { id: "gitlab", name: "GitLab", capabilities: {}, ready: false, blocked: "disabled" },
        { id: "github", name: "GitHub Issues", capabilities: {}, ready: true, blocked: "" },
      ], total: 2 }), { status: 200 });
    }
    if (url === "/api/integrations/ticketing/github" && (method === "GET" || method === "PUT")) {
      return new Response(JSON.stringify(GH_CONFIG), { status: 200 });
    }
    if (url === "/api/integrations/ticketing/github/test") {
      return new Response(JSON.stringify({ ok: true, checks: [{ name: "Server reachable and authenticated", ok: true, detail: "GitHub API" }], can_create_issues: true, summary: "Connected and authenticated. Permissions look sufficient; no issue was created." }), { status: 200 });
    }
    if (url.startsWith("/api/integrations/ticketing/github/projects")) {
      return new Response(JSON.stringify({ items: [{ id: 42, name: "app", path_with_namespace: "acme/app", web_url: "https://github.com/acme/app", issues_enabled: true }], total: 1 }), { status: 200 });
    }
    if (url.startsWith("/api/integrations/ticketing/github/users")) {
      return new Response(JSON.stringify({ items: [{ id: 7, username: "alice", name: "Alice" }], total: 1 }), { status: 200 });
    }
    if (url === "/api/integrations/ticketing/github/preview") {
      return new Response(JSON.stringify({ provider: "github", title: "GitHub ticket", description: "body", labels: ["security"], label_field: "security", project_id: 0, repository: "acme/app", target_id: "acme/app", finding_key: "fk1" }), { status: 200 });
    }
    if (url === "/api/integrations/ticketing/github/tickets" && method === "POST") {
      return new Response(JSON.stringify({ ticket: TICKET, created: true, reused: false, message: "Created issue #7 in acme/app" }), { status: 200 });
    }
    if (url.includes("/api/integrations/ticketing/github/tickets") && url.endsWith("/refresh")) {
      return new Response(JSON.stringify({ ticket: { ...TICKET, state: "closed" } }), { status: 200 });
    }
    return new Response("{}", { status: 200 });
  }));
  return calls;
}

describe("GitHub Issues ticketing", () => {
  it("configures GitHub through the provider selector and saves an owner/repo target", async () => {
    const calls = mockGitHubFetch();
    render(<ToastProvider><TicketingSettings /></ToastProvider>);
    const select = await screen.findByLabelText("Provider");
    fireEvent.change(select, { target: { value: "github" } });
    await waitFor(() => expect(screen.getByLabelText("GitHub API URL")).toHaveValue("https://api.github.com"));
    expect(screen.getByLabelText("Default repository")).toHaveValue("acme/app");
    fireEvent.click(screen.getByRole("button", { name: /Test connection/ }));
    await waitFor(() => expect(screen.getByText(/no issue was created/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/integrations/ticketing/github" && c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.url === "/api/integrations/ticketing/github" && c.method === "PUT")!;
    expect(JSON.parse(String(put.body)).repository).toBe("acme/app");
    expect(JSON.parse(String(put.body)).token).toBeUndefined();
  });

  it("creates a GitHub ticket and links the external issue", async () => {
    const calls = mockGitHubFetch();
    render(<ToastProvider><TicketPanel findingId="f1" initialTickets={[]} /></ToastProvider>);
    fireEvent.click(await screen.findByRole("button", { name: /Create Ticket/ }));
    await waitFor(() => expect(screen.getByLabelText("Title")).toHaveValue("GitHub ticket"));
    fireEvent.click(screen.getByRole("button", { name: /^Create Ticket$/ }));
    await waitFor(() => expect(screen.getByRole("link", { name: /View ticket #7/ })).toHaveAttribute("href", TICKET.external_url));
    const post = calls.find((c) => c.url === "/api/integrations/ticketing/github/tickets" && c.method === "POST")!;
    const body = JSON.parse(String(post.body));
    expect(body.repository).toBe("acme/app");
    expect(body.finding_id).toBe("f1");
  });

  it("refreshes and closes an existing GitHub ticket", async () => {
    const calls = mockGitHubFetch();
    render(<ToastProvider><TicketPanel findingId="f1" initialTickets={[TICKET]} /></ToastProvider>);
    await waitFor(() => expect(screen.getByText("Ticket #7")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Refresh status/ }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/refresh"))).toBe(true));
    expect(screen.getByText("GitHub Issues")).toBeInTheDocument();
  });
});
