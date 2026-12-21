import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import Vulnerabilities from "../pages/Vulnerabilities";
import { mockApi, vulnFixture } from "./helpers";

describe("URL-backed findings filters", () => {
  it("restores every filter from the URL and clears the URL when cleared", async () => {
    window.history.replaceState(
      {},
      "",
      "/vulnerabilities?q=openssl&severity=critical&applicability=probable&category=application&kev=true&fix=available&asset=web01&sort=severity",
    );
    const fetchMock = mockApi([
      ["/api/vulnerabilities", vulnFixture],
      ["/api/vulnerabilities/", vulnFixture.items[0]],
    ]);
    render(<Vulnerabilities />);
    await screen.findByRole("table");
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    const initial = urls.find((u) => u.startsWith("/api/vulnerabilities?")) ?? "";
    for (const part of [
      "q=openssl",
      "severity=critical",
      "applicability=probable",
      "category=application",
      "kev=true",
      "fix=available",
      "asset=web01",
      "sort=severity",
    ]) {
      expect(initial, `missing ${part} in ${initial}`).toContain(part);
    }
    await userEvent.click(screen.getByRole("button", { name: /^Filters/ }));
    await userEvent.click(screen.getByRole("button", { name: /Clear/ }));
    await waitFor(() => expect(window.location.search).toBe(""));
  });
});
