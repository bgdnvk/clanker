# User profile menu — screenshots and evidence

Captured from the local Clanker Guard build against the deterministic e2e
fixture with a signed-in administrator whose account profile was set to the
example identity through `PATCH /api/account` (the UI has no hardcoded user
data; the account fields came from the API).

## Before (prior header)

- `before-header-light.png` — old username + sign-out icon + flat theme button.
- `before-header-dark.png` — same control in dark mode.

## After (completed feature)

- `after-header-light.png` / `after-header-dark.png` — outlined profile pill
  with full name and chevron plus the separate circular theme toggle.
- `after-dropdown-light.png` / `after-dropdown-dark.png` — 335px dark-navy
  profile dropdown in both themes, showing dynamic full name, email, role line
  (`ADMIN · CLANKER GUARD`), sections, dividers and red Sign Out.
- `after-dropdown-mobile-light.png` — 390px mobile viewport, panel stays within
  the viewport and the header has no horizontal overflow.
- `after-account-light.png` / `after-account-dark.png` — Profile & Account
  page with personal information, password, roles/permissions, active sessions
  and appearance controls.

The reference screenshot referenced in the request was not present in the
workspace/session, so the visual match was checked against the written
specification (width, navy/slate palette, radius, dividers, icon style,
letter-spaced uppercase role line, red sign out, responsive clamp).
