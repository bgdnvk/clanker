import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { ChevronDown, LogOut, Moon, Settings as SettingsIcon, ShieldCheck, Sun, UserRound } from "lucide-react";
import { useState } from "react";
import { navigate } from "../lib/router";
import type { Theme } from "../lib/theme";

export interface ProfileMenuUser {
  displayName: string;
  fullName?: string;
  email?: string;
  organization?: string;
  username?: string;
  role?: string;
  application?: string;
  permissions?: { read: boolean; write: boolean; admin: boolean };
}

/**
 * Authenticated user control in the top bar. The same component is mounted in
 * AppShell for every authenticated screen, so navigation, theme and sign-out
 * behave identically everywhere.
 *
 * Radix handles outside-click, Escape, arrow-key navigation, typeahead and
 * returning focus to the trigger; the visual treatment lives in styles.css so
 * the panel follows the Clanker Guard navy/slate design tokens in both themes.
 */
export function UserProfileMenu({
  user,
  theme,
  onToggleTheme,
  onSignOut,
  signingOut = false,
}: {
  user: ProfileMenuUser;
  theme: Theme;
  onToggleTheme: () => void;
  onSignOut: () => void | Promise<void>;
  signingOut?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const application = user.application?.trim() || "Clanker Guard";
  const role = user.role?.trim() || "account";
  const roleLine = [role.toUpperCase(), user.organization?.trim().toUpperCase(), application.toUpperCase()]
    .filter(Boolean)
    .join(" · ");
  const canAdmin = Boolean(user.permissions?.admin ?? user.role === "admin");
  const displayName = user.displayName || user.fullName || user.username || "Account";

  function go(to: string) {
    setOpen(false);
    navigate(to);
  }

  return (
    <DropdownMenu.Root open={open} onOpenChange={setOpen} modal={false}>
      <DropdownMenu.Trigger asChild>
        <button
          type="button"
          className="profile-trigger"
          data-testid="profile-menu-trigger"
          title={`${displayName} — account menu`}
        >
          <UserRound className="profile-trigger-icon size-[18px]" strokeWidth={1.8} aria-hidden="true" />
          <span className="profile-trigger-name">{displayName}</span>
          <ChevronDown
            className="profile-trigger-chevron size-4"
            strokeWidth={1.9}
            aria-hidden="true"
            data-state={open ? "open" : "closed"}
          />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          className="profile-menu"
          align="end"
          side="bottom"
          sideOffset={10}
          collisionPadding={8}
          avoidCollisions
          data-testid="profile-menu"
        >
          <div className="profile-menu-identity">
            <div className="profile-menu-avatar" aria-hidden="true">
              <UserRound className="size-5" strokeWidth={1.7} />
            </div>
            <div className="min-w-0 flex-1">
              <div className="profile-menu-name">{displayName}</div>
              <div className="profile-menu-email">{user.email?.trim() || "No email address"}</div>
              <div className="profile-menu-role">
                <ShieldCheck className="size-3 shrink-0" strokeWidth={1.9} aria-hidden="true" />
                <span>{roleLine}</span>
              </div>
            </div>
          </div>

          <DropdownMenu.Separator className="profile-menu-divider" />
          <div className="profile-menu-section-label">Account</div>

          <DropdownMenu.Item className="profile-menu-item" onSelect={() => go("/account")}>
            <UserRound className="size-[18px]" strokeWidth={1.8} aria-hidden="true" />
            <span className="profile-menu-item-label">Profile &amp; Account</span>
          </DropdownMenu.Item>

          {canAdmin ? (
            <DropdownMenu.Item className="profile-menu-item" onSelect={() => go("/settings")}>
              <SettingsIcon className="size-[18px]" strokeWidth={1.8} aria-hidden="true" />
              <span className="profile-menu-item-label">Settings</span>
            </DropdownMenu.Item>
          ) : null}

          <DropdownMenu.Separator className="profile-menu-divider" />
          <div className="profile-menu-section-label">Preferences</div>

          <DropdownMenu.Item
            className="profile-menu-item"
            onSelect={() => {
              setOpen(false);
              onToggleTheme();
            }}
          >
            {theme === "dark" ? (
              <Sun className="size-[18px]" strokeWidth={1.8} aria-hidden="true" />
            ) : (
              <Moon className="size-[18px]" strokeWidth={1.8} aria-hidden="true" />
            )}
            <span className="profile-menu-item-label">
              {theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            </span>
          </DropdownMenu.Item>

          <DropdownMenu.Separator className="profile-menu-divider" />

          <DropdownMenu.Item
            className="profile-menu-item profile-menu-signout"
            disabled={signingOut}
            onSelect={(event) => {
              event.preventDefault();
              setOpen(false);
              void onSignOut();
            }}
          >
            <LogOut className="size-[18px]" strokeWidth={1.8} aria-hidden="true" />
            <span className="profile-menu-item-label">{signingOut ? "Signing out…" : "Sign Out"}</span>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
