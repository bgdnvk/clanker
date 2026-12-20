import { Eye, EyeOff, KeyRound, Loader2, LockKeyhole, Check } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, api, getToken, setToken, type AuthSession } from "../lib/api";
import { useAppVersion } from "../lib/version";
import { navigate, useQueryParam } from "../lib/router";
import { Brand } from "../components/Brand";
import { RadarArt } from "../components/RadarArt";
import { Button } from "../components/ui/Button";
import { Field, Input } from "../components/ui/Field";

/**
 * Sign-in screen.
 *
 * The dashboard used to ask for CLANKER_GUARD_TOKEN in a modal on every new
 * browser, which meant digging the secret out of a shell each time. A password
 * sign-in replaces that: the server sets an HttpOnly session cookie, so the
 * browser stays signed in for `--session-ttl` (30 days by default) across
 * reloads and server restarts.
 *
 * Token-only deployments still work: if no password is configured, this screen
 * renders the token form instead of pretending a password exists.
 */
function safeNext(raw: string | null): string {
  // Only same-origin paths: "//host" and "https://host" would turn a crafted
  // ?next= into an open redirect after a successful sign-in.
  if (!raw) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//")) return "/";
  return raw;
}

export default function Login() {
  const next = safeNext(useQueryParam("next"));
  const [session, setSession] = useState<AuthSession | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [token, setTokenValue] = useState(() => getToken());
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const version = useAppVersion();

  useEffect(() => {
    let cancelled = false;
    api
      .session()
      .then((s) => {
        if (!cancelled) setSession(s);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setLoadError(err instanceof ApiError ? err.message : "Cannot reach the Clanker Guard API.");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Already signed in (a back button, or a second tab): go straight through.
  useEffect(() => {
    if (session?.authenticated) navigate(next, { replace: true });
  }, [session, next]);

  async function submitPassword(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (!username.trim() || !password) {
      setError("Enter your username and password.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.login(username.trim(), password);
      // A password session makes a stored token pointless; dropping it keeps the
      // browser from sending two credentials at once.
      setToken("");
      navigate(next, { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        setError(
          err.status === 429
            ? "Too many failed attempts. Wait a few minutes, then try again."
            : err.status === 0
              ? "Cannot reach the Clanker Guard API. Is `clanker vuln serve` running?"
              : err.message || "Sign-in failed.",
        );
      } else {
        setError("Sign-in failed.");
      }
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  function submitToken(e: FormEvent) {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError("Paste the token printed by `clanker vuln serve`.");
      return;
    }
    setToken(trimmed);
    navigate(next, { replace: true });
  }

  const signInHint = session?.session_ttl
    ? `You will stay signed in on this browser for ${humanizeTTL(session.session_ttl)}.`
    : "You will stay signed in on this browser.";

  return (
    <div className="login-layout grid min-h-screen bg-bg lg:grid-cols-[1.05fr_1fr]">
      <aside className="login-intro brand-gradient relative isolate hidden overflow-hidden text-white lg:flex lg:flex-col lg:justify-between lg:p-12 xl:p-16" aria-hidden="true">
        <RadarArt className="login-art" />
        <Brand />
        <div className="my-14 max-w-[27rem]">
          <p className="text-xs font-semibold uppercase tracking-[0.15em] text-[#98e4ff]">Vulnerability management</p>
          <h2 className="mt-4 text-balance text-4xl font-semibold leading-[1.15] tracking-[-0.035em] xl:text-[2.75rem]">
            From first scan to verified fix
          </h2>
          <p className="mt-5 text-base leading-7 text-blue-100">
            See what’s installed, which vulnerabilities apply and who’s responsible for each fix.
          </p>
          <ul className="mt-8 space-y-4 border-t border-white/20 pt-7 text-sm text-blue-50">
            {[
              "Keep the evidence behind each finding.",
              "Route work to the team that owns the asset.",
              "Group findings by fix and verify changes with a rescan.",
            ].map((line) => (
              <li key={line} className="flex items-start gap-2.5">
                <Check className="mt-0.5 size-4 shrink-0 text-cyan-300" />
                {line}
              </li>
            ))}
          </ul>
        </div>
        <p className="text-xs text-blue-200">Clanker Guard · v{version}</p>
      </aside>

      <main className="flex items-center justify-center px-4 py-10 animate-fade-in">
      <div className="w-full max-w-[26rem]">
        <div className="mb-6 flex justify-center lg:hidden">
          <Brand />
        </div>

        <div className="login-form rounded-card border border-border bg-surface p-6 sm:p-8">
          {loadError ? (
            <div className="space-y-3">
              <h1 className="text-base font-semibold">Cannot reach the API</h1>
              <p role="alert" className="text-sm text-muted">
                {loadError}
              </p>
              <Button onClick={() => window.location.reload()}>Retry</Button>
            </div>
          ) : session === null ? (
            <div className="flex items-center gap-2 text-sm text-muted" role="status">
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> Checking authentication…
            </div>
          ) : !session.required ? (
            <div className="space-y-3">
              <h1 className="text-base font-semibold">No sign-in required</h1>
              <p className="text-sm text-muted">
                This server is bound to localhost with no password or token configured, so the dashboard is open.
              </p>
              <a href="/" className="text-sm text-accent underline underline-offset-2">
                Back to overview
              </a>
            </div>
          ) : session.methods.password ? (
            <form onSubmit={submitPassword} className="space-y-5" aria-busy={busy}>
              <div>
                <h1 className="flex items-center gap-2.5 text-2xl font-semibold tracking-tight">
                  <LockKeyhole className="size-5 text-accent" aria-hidden="true" /> Sign in
                </h1>
                <p className="mt-1 text-sm text-muted">{signInHint}</p>
              </div>

              <Field label="Username" htmlFor="login-username">
                <Input
                  id="login-username"
                  name="username"
                  autoComplete="username"
                  autoFocus
                  required
                  disabled={busy}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </Field>

              <Field label="Password" htmlFor="login-password">
                <div className="relative">
                  <Input
                    id="login-password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    disabled={busy}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? "login-error" : undefined}
                    className="pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    aria-pressed={showPassword}
                    className="absolute inset-y-0 right-0 grid w-9 place-items-center rounded-r-md text-subtle hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" aria-hidden="true" /> : <Eye className="h-4 w-4" aria-hidden="true" />}
                  </button>
                </div>
              </Field>

              {error ? (
                <p id="login-error" role="alert" className="text-sm text-critical">
                  {error}
                </p>
              ) : null}

              <Button type="submit" variant="primary" className="w-full" disabled={busy}>
                {busy ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> Signing in…
                  </>
                ) : (
                  "Sign in"
                )}
              </Button>

              {session.methods.token ? (
                <p className="text-xs text-subtle">
                  Scripts and the endpoint agent can keep using <span className="mono">X-Guard-Token</span>.
                </p>
              ) : null}
            </form>
          ) : (
            <form onSubmit={submitToken} className="space-y-5">
              <div>
                <h1 className="flex items-center gap-2.5 text-2xl font-semibold tracking-tight">
                  <KeyRound className="size-5 text-accent" aria-hidden="true" /> Enter the API token
                </h1>
                <p className="mt-1 text-sm text-muted">
                  This server has no dashboard password yet, so it asks for the token that{" "}
                  <span className="mono">clanker vuln serve</span> requires.
                </p>
              </div>
              <Field
                label="API token"
                htmlFor="login-token"
                hint={
                  <>
                    Used for this tab only (never stored in the browser). Replace it with a password sign-in:{" "}
                    <span className="mono">clanker vuln auth set-password</span>
                  </>
                }
              >
                <Input
                  id="login-token"
                  type="password"
                  autoComplete="off"
                  autoFocus
                  value={token}
                  onChange={(e) => setTokenValue(e.target.value)}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "login-error" : undefined}
                />
              </Field>
              {error ? (
                <p id="login-error" role="alert" className="text-sm text-critical">
                  {error}
                </p>
              ) : null}
              <Button type="submit" variant="primary" className="w-full">
                Continue
              </Button>
            </form>
          )}
        </div>

        <p className="mt-4 text-center text-xs text-muted">
          Clanker Guard keeps vulnerability data on this machine only.
        </p>
        <p className="mt-1 text-center text-xs text-muted lg:hidden">v{version}</p>
      </div>
      </main>
    </div>
  );
}

/** "720h0m0s" → "30 days"; the server reports seconds-friendly strings. */
export function humanizeTTL(ttl: string): string {
  const match = /^(\d+)h(\d+)m/.exec(ttl);
  if (!match) return "the configured session length";
  const hours = Number(match[1]);
  if (hours >= 24 && hours % 24 === 0) {
    const days = hours / 24;
    return days === 1 ? "1 day" : `${days} days`;
  }
  return hours === 1 ? "1 hour" : `${hours} hours`;
}
