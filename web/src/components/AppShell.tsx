import {
  KeyRound,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  Plus,
  Radar,
  Search,
  Server,
  Settings as SettingsIcon,
  Wrench,
  ShieldAlert,
  Sparkles,
  Sun,
  X,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, navigate, usePathname } from "../lib/router";
import { useTheme } from "../lib/useTheme";
import { UserProfileMenu } from "./UserProfileMenu";
import { Brand } from "./Brand";
import { Button } from "./ui/Button";
import { AskGuard } from "./AskGuard";
import { AuthGate } from "./AuthGate";
import { ErrorBoundary } from "./ErrorBoundary";
import { ApiError, api, getToken, setToken, type AuthSession } from "../lib/api";
import { useAppVersion } from "../lib/version";

// Navigation follows the workflow, not the data model: assess, review, fix, administer.
// Fleet owns endpoint agents as a top-level destination. Ownership lives inside Remediation
// (it is the first step of assignment), and Reports live inside Scans (they are the stored
// result of a scan), so neither competes for a top-level slot.
const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/assets", label: "Assets", icon: Server },
  { to: "/fleet", label: "Fleet", icon: Network },
  { to: "/scans", label: "Scans", icon: Radar },
  { to: "/vulnerabilities", label: "Findings", icon: ShieldAlert },
  { to: "/remediation", label: "Remediation", icon: Wrench },
];

// Administration is separated: it is not part of the daily loop, and mixing it into the list
// makes the operational items harder to scan.
const ADMIN_NAV = [{ to: "/settings", label: "Administration", icon: SettingsIcon }];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { theme, toggleTheme } = useTheme();
  const [mobileNav, setMobileNav] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [askOpen, setAskOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [authNeeded, setAuthNeeded] = useState(false);
  const [authReason, setAuthReason] = useState<"required" | "rejected" | "manual">("required");
  const [authVersion, setAuthVersion] = useState(0);
  const [session, setSession] = useState<AuthSession | null>(null);
  const version = useAppVersion();
  // Pages only mount once the auth model is known: an unauthenticated deep link
  // must redirect before it fires a request that would 401.
  const [sessionReady, setSessionReady] = useState(false);

  useEffect(() => {
    setMobileNav(false);
  }, [pathname]);

  // The account page and profile dialogs may update the signed-in person's
  // name or email; refresh the session data so the header updates immediately.
  useEffect(() => {
    let cancelled = false;
    const refresh = () => {
      api
        .session()
        .then((s) => {
          if (!cancelled) setSession(s);
        })
        .catch(() => {
          /* keep the previous label; a later request will recover */
        });
    };
    window.addEventListener("guard:account-updated", refresh);
    return () => {
      cancelled = true;
      window.removeEventListener("guard:account-updated", refresh);
    };
  }, []);

  // Resolve the authentication model before painting data: a password-protected
  // server redirects to /login, a token-only server keeps the unlock dialog, and
  // a loopback server with no credential renders as before.
  useEffect(() => {
    let cancelled = false;
    const here = window.location.pathname + window.location.search;
    (async () => {
      try {
        const s = await api.session();
        if (cancelled) return;
        setSession(s);
        setSessionReady(true);
        if (s.required && !s.authenticated) {
          if (s.methods.password) {
            // Never redirect from the login screen to itself: that nests ?next= and
            // can loop when two probes race.
            if (window.location.pathname !== "/login") {
              navigate(`/login?next=${encodeURIComponent(here)}`, { replace: true });
            }
            return;
          }
          setAuthNeeded(true);
          return;
        }
        setAuthNeeded(false);
      } catch {
        // A server built before password sign-in answers /api/auth/session with
        // the SPA shell rather than JSON; fall back to the token probe so those
        // deployments keep their unlock dialog.
        if (cancelled) return;
        setSessionReady(true);
        try {
          await api.meta();
          if (!cancelled) {
            setSession(null);
            setAuthNeeded(false);
          }
        } catch (err) {
          if (!cancelled && err instanceof ApiError && err.status === 401) {
            setAuthReason("rejected");
            setAuthNeeded(true);
          }
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [authVersion]);

  // React to any 401 from a data call: ask the server which credential it wants
  // before choosing a UI. A password deployment redirects to /login; a
  // token-only one opens the dialog. Probing here (rather than re-running the
  // effect above) is what keeps a 401 from re-triggering itself.
  useEffect(() => {
    let probing = false;
    const onUnauthorized = async () => {
      if (probing) return;
      probing = true;
      // A rejected token must not stay in place: leaving it stored means every
      // retry fails silently with the same 401.
      const hadToken = Boolean(getToken());
      if (hadToken) setToken("");
      // Later unauthenticated retries must not overwrite the explanation: once a
      // token was rejected, that is what the user needs to see.
      setAuthReason((current) => (hadToken || current === "rejected" ? "rejected" : "required"));
      try {
        const s = await api.session();
        setSession(s);
        if (s.required && !s.authenticated && s.methods.password) {
          const here = window.location.pathname + window.location.search;
          navigate(`/login?next=${encodeURIComponent(here)}`, { replace: true });
          return;
        }
      } catch {
        // Older server without the session endpoint: the token dialog is the
        // only way in.
      } finally {
        probing = false;
      }
      setAuthNeeded(true);
    };
    window.addEventListener("guard:unauthorized", onUnauthorized);
    return () => window.removeEventListener("guard:unauthorized", onUnauthorized);
  }, []);

  async function signOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await api.logout();
    } catch {
      // The cookie may already be gone; clearing local state is still correct.
    }
    setToken("");
    setSession(null);
    setAuthNeeded(false);
    setAuthVersion((v) => v + 1);
    navigate("/login", { replace: true });
    setSigningOut(false);
  }


  function submitSearch(e: React.FormEvent) {
    e.preventDefault();
    const q = query.trim();
    navigate(q ? `/vulnerabilities?q=${encodeURIComponent(q)}` : "/vulnerabilities");
  }

  const renderNav = (items: typeof NAV, label: string) => (
    <nav aria-label={label} className="flex flex-col gap-1">
      {items.map((item) => {
        const active =
          item.to === "/" ? pathname === "/" : pathname === item.to || pathname.startsWith(item.to + "/");
        const Icon = item.icon;
        return (
          <Link
            key={item.to}
            to={item.to}
            aria-current={active ? "page" : undefined}
            className="workspace-link"
          >
            <Icon className="size-[18px]" strokeWidth={1.8} aria-hidden="true" />
            {item.label}
          </Link>
        );
      })}
    </nav>
  );

  const nav = (
    <>
      <div className="flex-1">
        <p className="mb-3 mt-7 px-3.5 text-[0.65rem] font-semibold uppercase tracking-[0.15em] text-[#98adca]">
          Workspace
        </p>
        {renderNav(NAV, "Workflow")}
        <div className="mt-5 border-t border-white/10 pt-5">{renderNav(ADMIN_NAV, "Administration")}</div>
      </div>
      <div className="mt-6 border-t border-white/10 pb-5 pt-5">
        <Button
          variant="ghost"
          className="rail-action w-full text-white"
          onClick={() => navigate("/scans/new")}
        >
          <Plus className="size-4" aria-hidden="true" /> New Scan
        </Button>
        <p className="mt-4 text-center text-xs text-[#a4b6d1]" title="Version reported by this server">
          v{version}
        </p>
      </div>
    </>
  );

  return (
    <div className="workspace min-h-screen bg-bg">
      <a href="#main" className="skip-link">
        Skip to content
      </a>

      {/* Sidebar (desktop) */}
      <aside className="workspace-rail fixed inset-y-0 left-0 z-30 hidden w-60 flex-col overflow-y-auto px-4 lg:flex">
        <Link to="/" className="flex min-h-[72px] items-center border-b border-white/10 px-2 text-white" aria-label="Clanker Guard home">
          <Brand />
        </Link>
        {nav}
      </aside>

      {mobileNav ? (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="panel-scrim absolute inset-0" onClick={() => setMobileNav(false)} aria-hidden="true" />
          <div className="workspace-rail absolute inset-y-0 left-0 flex w-[min(18rem,92vw)] flex-col overflow-y-auto px-4">
            <div className="flex min-h-16 items-center justify-between border-b border-white/10 text-white">
              <Brand />
              <button
                className="rounded-md p-2 hover:bg-white/10"
                onClick={() => setMobileNav(false)}
                aria-label="Close navigation"
              >
                <X className="size-5" aria-hidden="true" />
              </button>
            </div>
            {nav}
          </div>
        </div>
      ) : null}

      <div className="lg:pl-60">
        <header className="workspace-topbar sticky top-0 z-20">
          <div className="mx-auto flex h-16 max-w-[100rem] items-center gap-1 px-3 sm:gap-2 sm:px-6 lg:h-[72px] xl:px-8">
            <Button
              variant="ghost"
              size="sm"
              className="lg:hidden"
              onClick={() => setMobileNav(true)}
              aria-label="Open navigation"
            >
              <Menu className="size-5" aria-hidden="true" />
            </Button>

            <span className="compact-brand mr-auto inline-flex sm:hidden"><Brand /></span>
            <form onSubmit={submitSearch} role="search" className="hidden min-w-0 flex-1 items-center sm:flex">
              <label htmlFor="global-search" className="sr-only">
                Search hostnames, IP addresses, packages or CVE identifiers
              </label>
              <div className="workspace-search relative w-full max-w-[30rem] rounded-control border border-border bg-surface-2">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 size-[17px] -translate-y-1/2 text-subtle"
                  aria-hidden="true"
                />
                <input
                  id="global-search"
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search host, IP, package or CVE…"
                  className="h-[38px] w-full bg-transparent pl-10 pr-3 text-sm placeholder:text-subtle focus-visible:outline-none"
                />
              </div>
            </form>

            <Button variant="secondary" size="sm" onClick={() => setAskOpen(true)} className="ask-guard hidden border-border sm:inline-flex">
              <Sparkles className="size-4 text-accent" aria-hidden="true" />
              Ask Guard
            </Button>

            <span className="mx-1 hidden h-6 w-px bg-border sm:block" aria-hidden="true" />
            {session?.authenticated ? (
              <UserProfileMenu
                user={{
                  displayName:
                    session.full_name?.trim() || session.username?.trim() || "Account",
                  fullName: session.full_name,
                  email: session.email,
                  organization: session.organization,
                  username: session.username,
                  role: session.role,
                  application: "Clanker Guard",
                  permissions: session.permissions,
                }}
                theme={theme}
                onToggleTheme={toggleTheme}
                onSignOut={signOut}
                signingOut={signingOut}
              />
            ) : (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setAuthReason("manual");
                  setAuthNeeded(true);
                }}
                aria-label="API token"
                title="API token"
              >
                <KeyRound className="h-4 w-4" aria-hidden="true" />
              </Button>
            )}

            <button
              type="button"
              className="profile-theme-toggle"
              data-testid="theme-toggle"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            >
              {theme === "dark" ? (
                <Sun className="size-[17px]" strokeWidth={1.85} aria-hidden="true" />
              ) : (
                <Moon className="size-[17px]" strokeWidth={1.85} aria-hidden="true" />
              )}
            </button>

            {/* The sidebar carries the primary action from lg up; below that this
                is the only visible entry point. */}
            <Button variant="primary" size="sm" className="shrink-0 whitespace-nowrap sm:ml-1 lg:hidden" onClick={() => navigate("/scans/new")}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              New Scan
            </Button>
          </div>
        </header>

        <main id="main" className="workspace-main mx-auto w-full max-w-[100rem] px-4 py-5 sm:px-6 sm:py-6 xl:px-8 xl:py-7">
          {/* Nothing renders until the auth model is known, and a
              password-protected server must not paint data before the redirect
              to /login lands. Token-only servers keep rendering the pages so
              their 401 drives the unlock dialog, exactly as before. */}
          {!sessionReady ? (
            <p role="status" className="py-10 text-sm text-muted">
              Checking access…
            </p>
          ) : session?.required && !session.authenticated && session.methods?.password ? (
            <p role="status" className="py-10 text-sm text-muted">
              Sign-in required — taking you to the sign-in page…
            </p>
          ) : (
            /* keyed so pages refetch after unlocking; isolated so one bad screen
               cannot blank the whole application */
            <ErrorBoundary resetKey={pathname + ":" + authVersion}>
              <div key={authVersion}>{children}</div>
            </ErrorBoundary>
          )}
        </main>
      </div>

      <AskGuard open={askOpen} onOpenChange={setAskOpen} />

      {authNeeded ? (
        <AuthGate
          reason={authReason}
          onClose={() => setAuthNeeded(false)}
          onAuthenticated={() => {
            setAuthNeeded(false);
            setAuthVersion((v) => v + 1);
          }}
        />
      ) : null}
    </div>
  );
}
