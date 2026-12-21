import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import Account from "../pages/Account";
import { ToastProvider } from "../components/ui/Toast";
import { mockApi } from "./helpers";

const PROFILE = {
  authenticated: true,
  principal: "password",
  username: "dana",
  full_name: "Dana Scully",
  display_name: "Dana Scully",
  email: "dana@example.com",
  organization: "X-Files",
  role: "operator",
  permissions: { read: true, write: true, admin: false },
  application: "Clanker Guard",
  created_at: "2026-01-02T03:04:05Z",
  updated_at: "2026-01-02T03:04:05Z",
  can_edit_profile: true,
  can_change_password: true,
  security: { session_ttl: "720h0m0s", session_idle_ttl: "2h0m0s", active_sessions: 2 },
};

const SESSIONS = {
  sessions: [
    { id: "current-session", issued_at: "2026-01-02T03:04:05Z", last_seen_at: "2026-01-02T03:04:05Z", expires_at: "2026-02-01T03:04:05Z", current: true },
    { id: "other-session", issued_at: "2026-01-01T03:04:05Z", last_seen_at: "2026-01-01T03:04:05Z", expires_at: "2026-02-01T03:04:05Z", current: false },
  ],
  session_ttl: "720h0m0s",
  session_idle_ttl: "2h0m0s",
};

describe("Profile & Account page", () => {
  it("loads dynamic profile data, saves edits and reports validation errors", async () => {
    const calls: { url: string; method: string; body?: string }[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ url, method, body: typeof init?.body === "string" ? init.body : undefined });
      if (url === "/api/account" && method === "GET") return new Response(JSON.stringify(PROFILE), { status: 200 });
      if (url === "/api/account" && method === "PATCH") {
        const patch = JSON.parse(String(init?.body)) as { full_name: string; email: string; organization: string };
        return new Response(JSON.stringify({ ...PROFILE, ...patch, display_name: patch.full_name }), { status: 200 });
      }
      if (url === "/api/auth/sessions") return new Response(JSON.stringify(SESSIONS), { status: 200 });
      return new Response(JSON.stringify({}), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <ToastProvider>
        <Account />
      </ToastProvider>,
    );
    expect(await screen.findByRole("heading", { name: "Profile & Account" })).toBeInTheDocument();
    expect(screen.getByLabelText("Full name")).toHaveValue("Dana Scully");
    expect(screen.getByLabelText("Email address")).toHaveValue("dana@example.com");
    expect(screen.getByText("Operator")).toBeInTheDocument();
    expect(screen.getByText((_, el) => el?.tagName === "P" && /Write access/.test(el.textContent ?? "") && /granted/.test(el.textContent ?? ""))).toBeInTheDocument();
    expect(screen.getByText((_, el) => el?.tagName === "P" && /Administrator access/.test(el.textContent ?? "") && /not granted/.test(el.textContent ?? ""))).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText("this session")).toBeInTheDocument());

    await userEvent.clear(screen.getByLabelText("Full name"));
    await userEvent.type(screen.getByLabelText("Full name"), "Dr. Dana Scully");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.getByText("Profile saved.")).toBeInTheDocument());
    const patch = calls.find((c) => c.url === "/api/account" && c.method === "PATCH");
    expect(JSON.parse(String(patch?.body))).toEqual({
      full_name: "Dr. Dana Scully",
      email: "dana@example.com",
      organization: "X-Files",
    });
  });

  it("validates and changes the password, then revokes other sessions", async () => {
    const calls: { url: string; method: string; body?: string }[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ url, method, body: typeof init?.body === "string" ? init.body : undefined });
      if (url === "/api/account") return new Response(JSON.stringify(PROFILE), { status: 200 });
      if (url === "/api/auth/sessions") return new Response(JSON.stringify(SESSIONS), { status: 200 });
      if (url === "/api/account/password") return new Response(JSON.stringify({ changed: true, sessions_invalidated: true }), { status: 200 });
      if (url === "/api/account/sessions/revoke-others") return new Response(JSON.stringify({ revoked: 1, current_kept: true }), { status: 200 });
      return new Response(JSON.stringify({}), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <ToastProvider>
        <Account />
      </ToastProvider>,
    );
    await screen.findByRole("heading", { name: "Profile & Account" });
    await userEvent.type(screen.getByLabelText("Current password"), "current-long-password");
    await userEvent.type(screen.getByLabelText("New password"), "short");
    await userEvent.type(screen.getByLabelText("Confirm new password"), "short");
    await userEvent.click(screen.getByRole("button", { name: /Change password/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/at least 10 characters/i);
    expect(calls.some((c) => c.url === "/api/account/password")).toBe(false);

    await userEvent.clear(screen.getByLabelText("New password"));
    await userEvent.type(screen.getByLabelText("New password"), "brand-new-long-password");
    await userEvent.clear(screen.getByLabelText("Confirm new password"));
    await userEvent.type(screen.getByLabelText("Confirm new password"), "brand-new-long-password");
    await userEvent.click(screen.getByRole("button", { name: /Change password/i }));
    await waitFor(() => expect(screen.getAllByText(/Password changed\. Other sessions were signed out\./i).length).toBeGreaterThan(0));
    const change = calls.find((c) => c.url === "/api/account/password");
    expect(JSON.parse(String(change?.body))).toEqual({
      current_password: "current-long-password",
      new_password: "brand-new-long-password",
    });

    await waitFor(() => expect(screen.getByRole("button", { name: /Sign out other sessions/i })).toBeEnabled());
    await userEvent.click(screen.getByRole("button", { name: /Sign out other sessions/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/account/sessions/revoke-others" && c.method === "POST")).toBe(true));
  });

  it("renders token principals as read-only and uses shared theme controls", async () => {
    mockApi([
      ["/api/account", {
        ...PROFILE,
        principal: "token",
        username: "api-token",
        full_name: "API Token",
        display_name: "API Token",
        email: "",
        organization: "",
        role: "admin",
        permissions: { read: true, write: true, admin: true },
        can_edit_profile: false,
        can_change_password: false,
      }],
    ]);
    render(
      <ToastProvider>
        <Account />
      </ToastProvider>,
    );
    await screen.findByRole("heading", { name: "Profile & Account" });
    expect(screen.getByText(/Signed in with the deployment API token/i)).toBeInTheDocument();
    expect(screen.queryByLabelText("Full name")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Dark mode/i }));
    expect(document.documentElement).toHaveClass("dark");
    expect(localStorage.getItem("clanker-guard.theme")).toBe("dark");
  });
});
