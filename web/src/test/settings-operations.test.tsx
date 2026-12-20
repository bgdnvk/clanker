import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import Settings from "../pages/Settings";
import { ToastProvider } from "../components/ui/Toast";

const SETTINGS = {
  policy: { fail_on: "high", fail_on_kev: false },
  offline_default: false,
  release_base: "",
  cache_path: "/data/intel.db",
  tool_version: "test",
  token_required: false,
  password_required: false,
  webhook_secret_set: true,
  operations: {
    "notify.webhook_url": "https://hooks.example/clanker",
    "notify.digest_hours": "24",
    "feeds.refresh_hours": "24",
    "runbook.template": "",
  },
  auth: { required: false, session_ttl: "720h0m0s", session_idle_ttl: "2h0m0s", auth_file: "" },
  capabilities: {},
};

function setup() {
  const calls: { url: string; method: string; body?: string }[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ url, method, body: typeof init?.body === "string" ? init.body : undefined });
    if (url === "/api/access/me") {
      return new Response(
        JSON.stringify({
          authenticated: true,
          username: "admin",
          role: "admin",
          permissions: { read: true, write: true, admin: true },
          accounts: 1,
        }),
        { status: 200 },
      );
    }
    if (url.startsWith("/api/settings")) {
      return new Response(JSON.stringify(SETTINGS), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return calls;
}

describe("operations settings", () => {
  it("keeps the saved webhook secret when saving without a new value", async () => {
    const calls = setup();
    render(
      <ToastProvider>
        <Settings initialTab="general" />
      </ToastProvider>,
    );
    const secretInput = (await screen.findByLabelText("Webhook signing secret")) as HTMLInputElement;
    await waitFor(() => expect(secretInput.placeholder).toMatch(/saved/));
    expect(screen.getByLabelText("Clear saved webhook signing secret")).not.toBeChecked();
    fireEvent.change(screen.getByLabelText("Digest interval (hours)"), { target: { value: "12" } });
    fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
    await waitFor(() => {
      const put = calls.find((c) => c.method === "PUT" && c.url === "/api/settings");
      expect(put).toBeDefined();
      const body = JSON.parse(String(put?.body));
      expect(body.operations["notify.digest_hours"]).toBe("12");
      expect(body.operations["notify.webhook_secret"]).toBeUndefined();
      expect(body.clear_webhook_secret).toBe(false);
      expect(body.policy).toBeUndefined();
    });
  });

  it("clears the stored secret only through the explicit control", async () => {
    const calls = setup();
    render(
      <ToastProvider>
        <Settings initialTab="general" />
      </ToastProvider>,
    );
    await screen.findByLabelText("Webhook signing secret");
    await waitFor(() => expect(screen.getByLabelText("Clear saved webhook signing secret")).toBeInTheDocument());
    fireEvent.click(screen.getByLabelText("Clear saved webhook signing secret"));
    fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
    await waitFor(() => {
      const put = calls.find((c) => c.method === "PUT" && c.url === "/api/settings");
      expect(put).toBeDefined();
      const body = JSON.parse(String(put?.body));
      expect(body.clear_webhook_secret).toBe(true);
      expect(body.operations["notify.webhook_secret"]).toBeUndefined();
    });
  });
});
