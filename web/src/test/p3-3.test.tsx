import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ApiError, friendlyError } from "../lib/api";
import { applyTheme, resolveInitialTheme } from "../lib/theme";
import { readStorage, removeStorage, writeStorage } from "../lib/storage";
import { FeedbackPanel } from "../components/FeedbackPanel";
import type { Vulnerability } from "../lib/api";

const FINDING = {
  id: "f-blocked",
  finding_id: "F-BLOCKED",
  report_id: "SCAN-1",
  cve: "CVE-2026-1111",
  asset: "host1",
  product: "openssl",
  installed_version: "3.0.1",
  ecosystem: "Ubuntu:24.04",
  severity: "high",
  affected: "confirmed_applicability",
  confidence: "high",
  validation_status: "validated",
  kev: false,
  epss: null,
  epss_percentile: null,
  cvss: 7.5,
  risk_score: 60,
  remediation: "Upgrade openssl.",
  source: "Ubuntu",
  advisory_id: "UBUNTU-1",
  first_seen: "2026-01-01T00:00:00Z",
  last_seen: "2026-01-02T00:00:00Z",
  explanation: "test",
  evidence: [],
  references: [],
  confidence_increase: [],
  confidence_reduction: [],
  risk_factors: [],
} satisfies Vulnerability;

describe("P3 accessibility and resilience helpers", () => {
  it("keeps pages usable when browser storage throws", async () => {
    const getItem = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    const setItem = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("blocked", "QuotaExceededError");
    });
    const removeItem = vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    expect(readStorage("anything")).toBeNull();
    expect(writeStorage("anything", "value")).toBe(false);
    expect(() => removeStorage("anything")).not.toThrow();
    expect(() => applyTheme("dark")).not.toThrow();
    expect(resolveInitialTheme()).toBe("light");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ error: "history store unavailable" }), { status: 503 })),
    );
    render(<FeedbackPanel finding={FINDING} onUpdated={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: /Review history/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Could not load review history/i);
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    getItem.mockRestore();
    setItem.mockRestore();
    removeItem.mockRestore();
  });

  it("turns known API conflict codes into plain-English guidance", () => {
    expect(friendlyError(new ApiError(409, "invalid_transition", "raw conflict"))).toMatch(/Reload the page/i);
    expect(friendlyError(new ApiError(403, "insufficient_role", "forbidden"))).toMatch(/role does not allow/i);
    expect(friendlyError(new ApiError(400, "asset_mismatch", "mismatch"))).toMatch(/different asset/i);
    expect(friendlyError(new ApiError(500, "internal_error", "server exploded"))).toBe("server exploded");
    expect(friendlyError(new Error("network down"))).toBe("network down");
    expect(friendlyError("weird", "fallback")).toBe("fallback");
  });
});
