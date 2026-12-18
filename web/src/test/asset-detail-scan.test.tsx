import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import AssetDetail from "../pages/AssetDetail";
import { ToastProvider } from "../components/ui/Toast";

const baseAsset = {
  host: "win01",
  agent_id: "AGT-1",
  asset: { hostname: "win01", os: "Windows", os_version: "11", arch: "x64" },
  report_id: "SCAN-1",
  last_scan: "2026-11-13T12:00:00Z",
  mode: "local",
  offline: false,
  agent: { version: "0.4.25", last_scan: "2026-11-13T12:00:00Z" },
  packages: [],
  package_count: 0,
  packages_truncated: false,
  findings: [],
  coverage: { packages_inspected: 0, packages_matched: 0, advisories_checked: 0, sources_used: [] },
  skipped: [],
  suppressed: [],
  coverage_notices: [],
  errors: [],
  policy: { fail_on: "", fail_on_kev: false },
  history: [],
};

function mockAsset(asset: Record<string, unknown>) {
  const calls: { url: string; method: string }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ url, method });
      if (url === "/api/assets/win01" && method === "GET") {
        return new Response(JSON.stringify(asset), { status: 200 });
      }
      if (url === "/api/agents/AGT-1/scan" && method === "POST") {
        return new Response(
          JSON.stringify({ task: { id: "TASK-1", agent_id: "AGT-1", kind: "scan", status: "queued" }, created: true }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
    }),
  );
  return calls;
}

describe("asset detail scan action", () => {
  it("queues a scan for this endpoint directly instead of opening the scan picker", async () => {
    const calls = mockAsset(baseAsset);
    render(
      <ToastProvider>
        <AssetDetail host="win01" />
      </ToastProvider>,
    );

    const scan = await screen.findByRole("button", { name: /Scan asset/i });
    expect(scan).toBeEnabled();
    await userEvent.click(scan);

    await waitFor(() =>
      expect(calls.some((c) => c.url === "/api/agents/AGT-1/scan" && c.method === "POST")).toBe(true),
    );
    expect(await screen.findByText(/Scan queued for win01/)).toBeInTheDocument();
    // It must never start an unrelated scan from the new-scan page.
    expect(calls.some((c) => c.method === "POST" && c.url.startsWith("/api/scan"))).toBe(false);
  });

  it("disables the scan button when no agent is enrolled for the asset", async () => {
    const { agent_id: _omit, ...withoutAgent } = baseAsset;
    mockAsset(withoutAgent);
    render(
      <ToastProvider>
        <AssetDetail host="win01" />
      </ToastProvider>,
    );
    const scan = await screen.findByRole("button", { name: /Scan asset/i });
    expect(scan).toBeDisabled();
  });
});
