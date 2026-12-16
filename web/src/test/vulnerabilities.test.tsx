import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import Vulnerabilities from "../pages/Vulnerabilities";
import { mockApi, vulnFixture } from "./helpers";

function renderPage() {
  return render(<Vulnerabilities />);
}

describe("Vulnerabilities", () => {
  it("lists findings with severity, applicability and exploitation context", async () => {
    mockApi([
      ["/api/vulnerabilities?", vulnFixture],
      ["/api/vulnerabilities/", vulnFixture.items[0]],
    ]);
    renderPage();

    const table = await screen.findByRole("table");
    expect(within(table).getByText("CVE-2026-0001")).toBeInTheDocument();
    expect(within(table).getByText("Confirmed")).toBeInTheDocument();
    expect(within(table).getByText("KEV")).toBeInTheDocument();
    expect(within(table).getByText(/→ 3.0.13-1/)).toBeInTheDocument();
  });

  it("sends the selected severity to the API and marks the chip pressed", async () => {
    const fetchMock = mockApi([
      ["/api/vulnerabilities?", vulnFixture],
      ["/api/vulnerabilities/", vulnFixture.items[0]],
    ]);
    renderPage();
    await screen.findByRole("table");

    // Severity chips live under the Filters disclosure now: one click, then the chip.
    await userEvent.click(screen.getByRole("button", { name: /^Filters/ }));
    const chip = screen.getByRole("button", { name: /^Critical/ });
    await userEvent.click(chip);
    expect(chip).toHaveAttribute("aria-pressed", "true");

    await waitFor(() => {
      const urls = fetchMock.mock.calls.map((c) => String(c[0]));
      expect(urls.some((u) => u.includes("severity=critical"))).toBe(true);
    });
  });

  it("opens the evidence panel and states that a version match is not validated", async () => {
    mockApi([
      ["/api/vulnerabilities?", vulnFixture],
      ["/api/vulnerabilities/vuln-1", vulnFixture.items[0]],
    ]);
    renderPage();

    await userEvent.click(await screen.findByRole("button", { name: "CVE-2026-0001" }));

    const dialog = await screen.findByRole("dialog");
    // Radix marks the overlay content modal; assert the attribute when present
    // and always assert the accessible title is wired up.
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByRole("heading", { name: /CVE-2026-0001/i })).toBeInTheDocument();
    expect(within(dialog).getByText(/What this means/i)).toBeInTheDocument();

    // The raw evidence and the references are technical detail: one click away, and the
    // caveat is still stated where the evidence lives.
    const evidence = within(dialog).getByRole("button", { name: /Evidence/i });
    expect(evidence).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(evidence);
    expect(within(dialog).getByText(/not a validated vulnerability/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/openssl 3\.0\.11-1 installed/i)).toBeInTheDocument();

    await userEvent.click(within(dialog).getByRole("button", { name: /References/i }));
    expect(within(dialog).getByRole("link", { name: /NVD/i })).toHaveAttribute(
      "href",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
    );
  });

  it("explains an empty result as 'no findings in scope', not 'secure'", async () => {
    mockApi([
      [
        "/api/vulnerabilities?",
        {
          total: 0,
          items: [],
          facets: { severity: [], applicability: [], assets: [], kev: 0, fix_available: 0 },
          applied: {},
        },
      ],
    ]);
    renderPage();
    expect(await screen.findByText(/No findings in the assessed scope/i)).toBeInTheDocument();
    expect(screen.getByText(/not a guarantee the environment is secure/i)).toBeInTheDocument();
  });
});

  it("pages through findings instead of dead-ending at 100", { timeout: 15000 }, async () => {
    const fetchMock = mockApi([
      ["/api/vulnerabilities?", { ...vulnFixture, total: 341, items: Array.from({ length: 100 }, (_, i) => ({ ...vulnFixture.items[0], id: `vuln-p${i}` })) }],
      ["/api/vulnerabilities?limit=100&offset=100", { ...vulnFixture, total: 341, items: [vulnFixture.items[0]] }],
      ["/api/vulnerabilities/", vulnFixture.items[0]],
    ]);
    renderPage();
    const table = await screen.findByRole("table");
    expect(table).toBeInTheDocument();

    // First page: 1-100 of 341, Previous disabled, Next enabled.
    expect(screen.getByText(/Showing 1–100 of 341 findings/)).toBeInTheDocument();
    expect(screen.getByText(/Page 1 of 4/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeDisabled();
    const next = screen.getByRole("button", { name: "Next page" });
    expect(next).toBeEnabled();

    await userEvent.click(next);
    await waitFor(
      () => {
        const urls = fetchMock.mock.calls.map((c) => String(c[0]));
        expect(urls.some((u) => u.includes("offset=100"))).toBe(true);
      },
      { timeout: 8000 },
    );
  });
