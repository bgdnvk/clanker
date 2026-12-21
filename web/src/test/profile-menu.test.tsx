import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { AppShell } from "../components/AppShell";
import { UserProfileMenu } from "../components/UserProfileMenu";

interface MockAccount {
  role: "admin" | "operator" | "viewer";
  permissions: { read: boolean; write: boolean; admin: boolean };
}

const ADMIN: MockAccount = { role: "admin", permissions: { read: true, write: true, admin: true } };
const VIEWER: MockAccount = { role: "viewer", permissions: { read: true, write: false, admin: false } };

function session(account: MockAccount) {
  return {
    authenticated: true,
    required: true,
    principal: "password",
    username: "derek",
    full_name: "Derek Zacharias",
    email: "derek_zacharias@hotmail.com",
    organization: "",
    role: account.role,
    permissions: account.permissions,
    methods: { password: true, token: false },
  };
}

function mockShell(account: MockAccount, logoutStatus = 200) {
  const calls: { url: string; method: string }[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ url, method });
    if (url === "/api/auth/session") return new Response(JSON.stringify(session(account)), { status: 200 });
    if (url === "/api/auth/logout") return new Response(JSON.stringify({ authenticated: false }), { status: logoutStatus });
    if (url === "/api/meta") return new Response(JSON.stringify({ tool: "clanker-guard", capabilities: {} }), { status: 200 });
    return new Response(JSON.stringify({}), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return calls;
}

describe("user profile menu", () => {
  it("shows dynamic account information, opens and closes, and exposes only authorized options", async () => {
    mockShell(ADMIN);
    render(
      <AppShell>
        <p>content</p>
      </AppShell>,
    );
    const trigger = await screen.findByTestId("profile-menu-trigger");
    expect(trigger).toHaveTextContent("Derek Zacharias");
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(trigger);
    const menu = await screen.findByRole("menu");
    expect(within(menu).getByText("Derek Zacharias")).toBeInTheDocument();
    expect(within(menu).getByText("derek_zacharias@hotmail.com")).toBeInTheDocument();
    expect(within(menu).getByText(/ADMIN.*CLANKER GUARD/i)).toBeInTheDocument();
    expect(within(menu).getByRole("menuitem", { name: /Profile & Account/i })).toBeInTheDocument();
    expect(within(menu).getByRole("menuitem", { name: /^Settings$/ })).toBeInTheDocument();
    expect(within(menu).getByRole("menuitem", { name: /Switch to Dark Mode/i })).toBeInTheDocument();
    expect(within(menu).getByRole("menuitem", { name: /Sign Out/i })).toHaveClass("profile-menu-signout");

    // Clicking the trigger again closes the menu.
    await userEvent.click(trigger);
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());

    // Escape closes and returns focus to the trigger.
    await userEvent.click(trigger);
    await screen.findByRole("menu");
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());
    expect(trigger).toHaveFocus();

    // Clicking outside closes it.
    await userEvent.click(trigger);
    await screen.findByRole("menu");
    await userEvent.click(screen.getByText("content"));
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());
  });

  it("hides Settings for non-admin roles while keeping personal account options", async () => {
    mockShell(VIEWER);
    render(
      <AppShell>
        <p>content</p>
      </AppShell>,
    );
    const trigger = await screen.findByTestId("profile-menu-trigger");
    await userEvent.click(trigger);
    const menu = await screen.findByRole("menu");
    expect(within(menu).getByRole("menuitem", { name: /Profile & Account/i })).toBeInTheDocument();
    expect(within(menu).queryByRole("menuitem", { name: /^Settings$/ })).not.toBeInTheDocument();
    expect(within(menu).getByText(/VIEWER.*CLANKER GUARD/i)).toBeInTheDocument();
  });

  it("navigates to Profile & Account and Settings from the menu", async () => {
    mockShell(ADMIN);
    render(
      <AppShell>
        <p>content</p>
      </AppShell>,
    );
    await userEvent.click(await screen.findByTestId("profile-menu-trigger"));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Profile & Account/i }));
    expect(window.location.pathname).toBe("/account");
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());

    window.history.replaceState({}, "", "/");
    await userEvent.click(screen.getByTestId("profile-menu-trigger"));
    await userEvent.click(await screen.findByRole("menuitem", { name: /^Settings$/ }));
    expect(window.location.pathname).toBe("/settings");
  });

  it("keeps the dropdown theme item and circular header toggle synchronized", async () => {
    mockShell(ADMIN);
    render(
      <AppShell>
        <p>content</p>
      </AppShell>,
    );
    const trigger = await screen.findByTestId("profile-menu-trigger");
    await userEvent.click(trigger);
    await userEvent.click(await screen.findByRole("menuitem", { name: /Switch to Dark Mode/i }));
    await waitFor(() => expect(document.documentElement).toHaveClass("dark"));
    expect(localStorage.getItem("clanker-guard.theme")).toBe("dark");
    expect(screen.getByRole("button", { name: /Switch to light theme/i })).toBeInTheDocument();

    // Reopening shows the inverse label; the separate header toggle reverses it too.
    await userEvent.click(trigger);
    expect(await screen.findByRole("menuitem", { name: /Switch to Light Mode/i })).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: /Switch to light theme/i }));
    await waitFor(() => expect(document.documentElement).not.toHaveClass("dark"));
    expect(localStorage.getItem("clanker-guard.theme")).toBe("light");
    await userEvent.click(trigger);
    expect(await screen.findByRole("menuitem", { name: /Switch to Dark Mode/i })).toBeInTheDocument();
  });

  it("signs out from the menu, clears local auth state and navigates to login", async () => {
    const calls = mockShell(ADMIN);
    render(
      <AppShell>
        <p>content</p>
      </AppShell>,
    );
    await userEvent.click(await screen.findByTestId("profile-menu-trigger"));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Sign Out/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/login"));
    expect(calls.some((c) => c.url === "/api/auth/logout" && c.method === "POST")).toBe(true);
  });

  it("supports keyboard opening and arrow navigation with Escape returning focus", async () => {
    mockShell(ADMIN);
    render(
      <AppShell>
        <p>content</p>
      </AppShell>,
    );
    const trigger = await screen.findByTestId("profile-menu-trigger");
    trigger.focus();
    await userEvent.keyboard("{Enter}");
    const menu = await screen.findByRole("menu");
    expect(menu).toBeInTheDocument();
    await waitFor(() =>
      expect(within(menu).getByRole("menuitem", { name: /Profile & Account/i })).toHaveFocus(),
    );
    await userEvent.keyboard("{ArrowDown}");
    expect(within(menu).getByRole("menuitem", { name: /^Settings$/ })).toHaveFocus();
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());
    expect(trigger).toHaveFocus();
  });
});

describe("UserProfileMenu component", () => {
  it("is reusable with explicit props and shows organization when present", async () => {
    const onToggle = vi.fn();
    const onSignOut = vi.fn();
    render(
      <UserProfileMenu
        user={{
          displayName: "Dana Scully",
          email: "dana@example.com",
          organization: "X-Files",
          role: "operator",
          permissions: { read: true, write: true, admin: false },
        }}
        theme="light"
        onToggleTheme={onToggle}
        onSignOut={onSignOut}
      />,
    );
    await userEvent.click(screen.getByTestId("profile-menu-trigger"));
    const menu = await screen.findByRole("menu");
    expect(within(menu).getByText(/OPERATOR.*X-FILES.*CLANKER GUARD/i)).toBeInTheDocument();
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Switch to Dark Mode/i }));
    expect(onToggle).toHaveBeenCalledTimes(1);
  });
});
