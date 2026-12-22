import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import Settings from "../pages/Settings";
import { mockApi } from "./helpers";

const capabilities = {
  local_scan: true,
  network_scan: true,
  sbom_scan: true,
  llm: false,
  agent_push: true,
};

function settingsFixture() {
  return {
    policy: { fail_on: "", fail_on_kev: false },
    offline_default: false,
    release_base: "",
    cache_path: "/tmp/intel.db",
    tool_version: "test-1.0",
    token_required: false,
    password_required: false,
    auth: { required: false, session_ttl: "1h", auth_file: "/tmp/auth.json" },
    capabilities,
  };
}

describe("capability reporting", () => {
  it("renders the capability values returned by the API, not a hardcoded list", async () => {
    mockApi([
      ["/api/access/me", { authenticated: true, username: "", role: "admin", permissions: { read: true, write: true, admin: true }, accounts: 0 }],
      ["/api/settings", settingsFixture()],
    ]);
    window.history.replaceState({}, "", "/settings?tab=access");
    render(<Settings initialTab="access" />);

    const heading = await screen.findByText(/Capabilities in this build/i, {}, { timeout: 5000 });
    const card = heading.closest("div")?.parentElement;
    expect(card).toBeTruthy();

    for (const [name, available] of Object.entries(capabilities)) {
      const row = screen.getByText(name, { exact: true }).closest("li");
      expect(row, `row for ${name}`).toBeTruthy();
      expect(within(row!).getByText(available ? "available" : "not in this build", { exact: true })).toBeInTheDocument();
    }
  });

  it("keeps an unsupported capability visible as unavailable", async () => {
    mockApi([
      ["/api/access/me", { authenticated: true, username: "", role: "admin", permissions: { read: true, write: true, admin: true }, accounts: 0 }],
      ["/api/settings", { ...settingsFixture(), capabilities: { ...capabilities, network_scan: false, llm: false } }],
    ]);
    window.history.replaceState({}, "", "/settings?tab=access");
    render(<Settings initialTab="access" />);

    await screen.findByText("network_scan", { exact: true }, { timeout: 5000 });
    const network = screen.getByText("network_scan", { exact: true }).closest("li")!;
    expect(within(network).getByText("not in this build", { exact: true })).toBeInTheDocument();
    const llm = screen.getByText("llm", { exact: true }).closest("li")!;
    expect(within(llm).getByText("not in this build", { exact: true })).toBeInTheDocument();
    const sbom = screen.getByText("sbom_scan", { exact: true }).closest("li")!;
    expect(within(sbom).getByText("available", { exact: true })).toBeInTheDocument();
  });
});
