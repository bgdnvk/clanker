import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import NewScan from "../pages/NewScan";

function stubApi() {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/agents")) {
        return new Response(JSON.stringify({ fleet: { enrolled: [], count: 0 } }), { status: 200 });
      }
      if (url.startsWith("/api/meta")) {
        return new Response(JSON.stringify({ tool: "clanker-guard", capabilities: {} }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
    }),
  );
}

describe("scan type selection", () => {
  it("keeps the chosen type's highlight on the card itself", async () => {
    stubApi();
    render(<NewScan />);
    const local = screen.getByRole("button", { name: /Local System/i });
    const network = screen.getByRole("button", { name: /Network/i });

    // Local is the default choice and must carry the selected class.
    expect(local).toHaveAttribute("aria-pressed", "true");
    expect(local.className).toContain("card-selected");
    expect(network).toHaveAttribute("aria-pressed", "false");
    expect(network.className).not.toContain("card-selected");

    await userEvent.click(network);
    // The highlight moves with the choice and stays on the pressed card.
    expect(network).toHaveAttribute("aria-pressed", "true");
    expect(network.className).toContain("card-selected");
    expect(local).toHaveAttribute("aria-pressed", "false");
    expect(local.className).not.toContain("card-selected");
  });

  it("sets the selected border inline, so stylesheet order cannot hide it", async () => {
    stubApi();
    render(<NewScan />);
    const local = screen.getByRole("button", { name: /Local System/i });
    const network = screen.getByRole("button", { name: /Network/i });
    expect(local.style.borderColor).toContain("--accent");
    expect(network.style.borderColor).toBe("");
    await userEvent.click(network);
    expect(network.style.borderColor).toContain("--accent");
    expect(local.style.borderColor).toBe("");
  });
});
