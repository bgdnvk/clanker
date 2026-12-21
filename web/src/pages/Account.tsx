import {
  Check,
  KeyRound,
  Laptop,
  LockKeyhole,
  Moon,
  ShieldCheck,
  Sun,
  UserRound,
  X,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, api, type AccountProfile } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { useTheme } from "../lib/useTheme";
import { formatDate } from "../lib/format";
import { PageHeader } from "../components/PageHeader";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Banner, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Field, Input } from "../components/ui/Field";
import { useToast } from "../components/ui/Toast";

const ROLE_DESCRIPTIONS: Record<string, string> = {
  admin: "Full access, including application settings, integrations and account management.",
  operator: "Can scan, assign and remediate work, ticket findings and accept risk.",
  viewer: "Can read findings, reports and assets. Cannot change security data.",
};

const PERMISSION_LABELS: { key: "read" | "write" | "admin"; label: string; detail: string }[] = [
  { key: "read", label: "Read access", detail: "View overview, assets, findings, reports and remediation work." },
  { key: "write", label: "Write access", detail: "Start scans, assign work, update remediation and lodge reviews." },
  { key: "admin", label: "Administrator access", detail: "Manage settings, integrations, intelligence, audit and accounts." },
];

function roleLabel(role: string): string {
  switch (role) {
    case "admin":
      return "Administrator";
    case "operator":
      return "Operator";
    case "viewer":
      return "Viewer";
    default:
      return role ? role.charAt(0).toUpperCase() + role.slice(1) : "Member";
  }
}

export default function Account() {
  const profileReq = useAsync(() => api.account());
  const { theme, setTheme } = useTheme();
  const { push } = useToast();
  const [account, setAccount] = useState<AccountProfile | null>(null);

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [organization, setOrganization] = useState("");
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [profileSaved, setProfileSaved] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordSaved, setPasswordSaved] = useState(false);

  const [revoking, setRevoking] = useState(false);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [sessionsNotice, setSessionsNotice] = useState<string | null>(null);

  const sessionsReq = useAsync(
    () => (account?.principal === "password" ? api.sessions() : Promise.resolve(null)),
    [account?.principal],
  );

  useEffect(() => {
    if (!profileReq.data) return;
    const p = profileReq.data;
    setAccount(p);
    setFullName(p.full_name ?? "");
    setEmail(p.email ?? "");
    setOrganization(p.organization ?? "");
  }, [profileReq.data]);

  if (profileReq.loading && !account) return <LoadingBlock label="Loading account profile" />;
  if (profileReq.error) return <ErrorState message={profileReq.error.message} onRetry={profileReq.reload} />;
  if (!account) return null;

  const isPasswordAccount = account.principal === "password";
  const canAdmin = Boolean(account.permissions.admin);
  const dirty =
    fullName.trim() !== (account.full_name ?? "") ||
    email.trim() !== (account.email ?? "") ||
    organization.trim() !== (account.organization ?? "");

  async function saveProfile(event: FormEvent) {
    event.preventDefault();
    if (savingProfile) return;
    setProfileError(null);
    setProfileSaved(false);
    if (email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setProfileError("Enter a valid email address.");
      return;
    }
    setSavingProfile(true);
    try {
      const updated = await api.updateAccount({
        full_name: fullName.trim(),
        email: email.trim(),
        organization: organization.trim(),
      });
      setAccount(updated);
      setFullName(updated.full_name ?? "");
      setEmail(updated.email ?? "");
      setOrganization(updated.organization ?? "");
      setProfileSaved(true);
      push("Profile updated");
      window.dispatchEvent(new Event("guard:account-updated"));
    } catch (err) {
      setProfileError(err instanceof ApiError ? err.message : "Could not save the profile.");
    } finally {
      setSavingProfile(false);
    }
  }

  function resetProfileForm() {
    setFullName(account?.full_name ?? "");
    setEmail(account?.email ?? "");
    setOrganization(account?.organization ?? "");
    setProfileError(null);
    setProfileSaved(false);
  }

  async function changePassword(event: FormEvent) {
    event.preventDefault();
    if (savingPassword) return;
    setPasswordError(null);
    setPasswordSaved(false);
    if (!currentPassword) {
      setPasswordError("Enter your current password.");
      return;
    }
    if (newPassword.length < 10) {
      setPasswordError("The new password must be at least 10 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError("The new password and confirmation do not match.");
      return;
    }
    if (newPassword === currentPassword) {
      setPasswordError("Choose a password different from the current one.");
      return;
    }
    setSavingPassword(true);
    try {
      await api.changePassword({ current_password: currentPassword, new_password: newPassword });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPasswordSaved(true);
      push("Password changed. Other sessions were signed out.");
      sessionsReq.reload();
    } catch (err) {
      setPasswordError(err instanceof ApiError ? err.message : "Could not change the password.");
    } finally {
      setSavingPassword(false);
    }
  }

  async function revokeOtherSessions() {
    if (revoking) return;
    setRevoking(true);
    setSessionsError(null);
    setSessionsNotice(null);
    try {
      const res = await api.revokeOtherSessions();
      const message =
        res.revoked === 0
          ? "No other sessions were active."
          : `Signed out ${res.revoked} other session${res.revoked === 1 ? "" : "s"}.`;
      setSessionsNotice(message);
      push(message);
      sessionsReq.reload();
    } catch (err) {
      setSessionsError(err instanceof ApiError ? err.message : "Could not sign out other sessions.");
    } finally {
      setRevoking(false);
    }
  }

  const sessions = sessionsReq.data?.sessions ?? [];
  const otherSessions = sessions.filter((s) => !s.current);
  const roleText = roleLabel(account.role);

  return (
    <div className="mx-auto max-w-5xl">
      <PageHeader
        title="Profile & Account"
        description="Review and update your personal account details, password and active sessions."
      />

      {!isPasswordAccount ? (
        account.principal === "token" ? (
          <Banner tone="info" title="Signed in with the deployment API token">
            This session uses the shared deployment token, so personal profile details and passwords are read-only here.
            Use a password account to manage personal information, or replace the token under Administration → General.
          </Banner>
        ) : (
          <Banner tone="info" title="Local loopback access">
            This server has no password or token configured, so there is no personal account to edit. Configure a
            dashboard password to manage profile details, passwords and sessions.
          </Banner>
        )
      ) : null}

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <div className="space-y-4">
          <Card>
            <CardHeader
              title={
                <span className="flex items-center gap-2">
                  <UserRound className="size-[18px] text-accent" strokeWidth={1.8} aria-hidden="true" />
                  Personal information
                </span>
              }
              description="The name and contact details shown in your profile menu."
            />
            <CardBody>
              {isPasswordAccount ? (
                <form onSubmit={saveProfile} className="space-y-4" aria-label="Personal information" noValidate>
                  <Field label="Username" htmlFor="account-username" hint="Your sign-in name is managed by an administrator.">
                    <Input id="account-username" value={account.username} readOnly disabled />
                  </Field>
                  <Field label="Full name" htmlFor="account-full-name">
                    <Input
                      id="account-full-name"
                      name="full_name"
                      autoComplete="name"
                      value={fullName}
                      onChange={(e) => {
                        setFullName(e.target.value);
                        setProfileSaved(false);
                      }}
                      placeholder="Your full name"
                    />
                  </Field>
                  <Field label="Email address" htmlFor="account-email">
                    <Input
                      id="account-email"
                      name="email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => {
                        setEmail(e.target.value);
                        setProfileSaved(false);
                      }}
                      placeholder="you@example.com"
                    />
                  </Field>
                  <Field
                    label="Organization / tenant"
                    htmlFor="account-organization"
                    hint="Optional. Shown alongside the application name in your profile menu."
                  >
                    <Input
                      id="account-organization"
                      name="organization"
                      autoComplete="organization"
                      value={organization}
                      onChange={(e) => {
                        setOrganization(e.target.value);
                        setProfileSaved(false);
                      }}
                      placeholder="Optional organization or tenant"
                    />
                  </Field>
                  {profileError ? (
                    <p role="alert" className="text-sm text-critical">
                      {profileError}
                    </p>
                  ) : null}
                  {profileSaved ? (
                    <p role="status" className="text-sm text-low">
                      Profile saved.
                    </p>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button type="submit" variant="primary" disabled={savingProfile || !dirty}>
                      {savingProfile ? "Saving…" : "Save changes"}
                    </Button>
                    <Button variant="ghost" onClick={resetProfileForm} disabled={savingProfile || !dirty}>
                      Reset
                    </Button>
                  </div>
                </form>
              ) : (
                <dl className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
                  <AccountDetail label="Username" value={account.username} />
                  <AccountDetail label="Display name" value={account.display_name} />
                  <AccountDetail label="Role" value={roleText} />
                  <AccountDetail label="Application" value={account.application} />
                </dl>
              )}
            </CardBody>
          </Card>

          {isPasswordAccount ? (
            <Card>
              <CardHeader
                title={
                  <span className="flex items-center gap-2">
                    <KeyRound className="size-[18px] text-accent" strokeWidth={1.8} aria-hidden="true" />
                    Password
                  </span>
                }
                description="Changing your password signs out every other browser session and keeps this one signed in."
              />
              <CardBody>
                <form onSubmit={changePassword} className="space-y-4" aria-label="Change password">
                  <Field label="Current password" htmlFor="account-current-password">
                    <Input
                      id="account-current-password"
                      type="password"
                      autoComplete="current-password"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      aria-invalid={passwordError ? true : undefined}
                    />
                  </Field>
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <Field label="New password" htmlFor="account-new-password" hint="At least 10 characters.">
                      <Input
                        id="account-new-password"
                        type="password"
                        autoComplete="new-password"
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                      />
                    </Field>
                    <Field label="Confirm new password" htmlFor="account-confirm-password">
                      <Input
                        id="account-confirm-password"
                        type="password"
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                      />
                    </Field>
                  </div>
                  {passwordError ? (
                    <p role="alert" className="text-sm text-critical">
                      {passwordError}
                    </p>
                  ) : null}
                  {passwordSaved ? (
                    <p role="status" className="text-sm text-low">
                      Password changed. Other sessions were signed out.
                    </p>
                  ) : null}
                  <Button type="submit" variant="primary" disabled={savingPassword}>
                    <LockKeyhole className="size-4" strokeWidth={1.8} aria-hidden="true" />
                    {savingPassword ? "Changing…" : "Change password"}
                  </Button>
                </form>
              </CardBody>
            </Card>
          ) : null}
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader
              title={
                <span className="flex items-center gap-2">
                  <ShieldCheck className="size-[18px] text-accent" strokeWidth={1.8} aria-hidden="true" />
                  Roles &amp; permissions
                </span>
              }
              description="Your role is checked by the server on every request."
            />
            <CardBody className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge className="border-accent/40 bg-accent-soft text-accent">{roleText}</Badge>
                <span className="text-xs text-muted">{account.application}</span>
              </div>
              <p className="text-sm text-muted">{ROLE_DESCRIPTIONS[account.role] ?? "Your permissions are managed by an administrator."}</p>
              <ul className="space-y-2">
                {PERMISSION_LABELS.map((item) => {
                  const granted = Boolean(account.permissions[item.key]);
                  return (
                    <li key={item.key} className="flex items-start gap-2.5 text-sm">
                      {granted ? (
                        <Check className="mt-0.5 size-4 shrink-0 text-low" strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <X className="mt-0.5 size-4 shrink-0 text-subtle" strokeWidth={2} aria-hidden="true" />
                      )}
                      <div>
                        <p className="font-medium">
                          {item.label}{" "}
                          <span className="font-normal text-muted">({granted ? "granted" : "not granted"})</span>
                        </p>
                        <p className="text-xs leading-5 text-muted">{item.detail}</p>
                      </div>
                    </li>
                  );
                })}
              </ul>
              <dl className="grid grid-cols-1 gap-2 border-t border-border pt-3 text-xs text-muted">
                {account.organization ? <AccountDetail label="Organization / tenant" value={account.organization} compact /> : null}
                {account.created_at ? <AccountDetail label="Account created" value={formatDate(account.created_at)} compact /> : null}
                {account.updated_at ? <AccountDetail label="Last updated" value={formatDate(account.updated_at)} compact /> : null}
              </dl>
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title={
                <span className="flex items-center gap-2">
                  <Laptop className="size-[18px] text-accent" strokeWidth={1.8} aria-hidden="true" />
                  Security preferences
                </span>
              }
              description="Active sign-in sessions for your account."
            />
            <CardBody className="space-y-4">
              {isPasswordAccount ? (
                <>
                  <dl className="grid grid-cols-1 gap-2 text-xs text-muted sm:grid-cols-2">
                    <AccountDetail
                      label="Session lifetime"
                      value={account.security.session_ttl || "Configured by server"}
                      compact
                    />
                    <AccountDetail
                      label="Inactivity timeout"
                      value={account.security.session_idle_ttl || "Configured by server"}
                      compact
                    />
                  </dl>
                  {sessionsReq.error ? (
                    <p role="alert" className="text-sm text-critical">
                      {sessionsReq.error.message}
                    </p>
                  ) : null}
                  {sessionsReq.loading && !sessionsReq.data ? (
                    <p role="status" className="text-xs text-muted">Loading active sessions…</p>
                  ) : sessions.length > 0 ? (
                    <ul className="space-y-2">
                      {sessions.map((sess) => (
                        <li key={sess.id} className="rounded-md border border-border px-3 py-2 text-xs text-muted">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="mono">{sess.id.slice(0, 8)}</span>
                            {sess.current ? (
                              <Badge className="border-low/30 bg-low-soft text-low">this session</Badge>
                            ) : null}
                          </div>
                          <p className="mt-1">
                            Last used {formatDate(sess.last_seen_at)} · expires {formatDate(sess.expires_at)}
                          </p>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-muted">No active password sessions.</p>
                  )}
                  {sessionsError ? (
                    <p role="alert" className="text-sm text-critical">
                      {sessionsError}
                    </p>
                  ) : null}
                  {sessionsNotice ? (
                    <p role="status" className="text-sm text-low">
                      {sessionsNotice}
                    </p>
                  ) : null}
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void revokeOtherSessions()}
                    disabled={revoking || otherSessions.length === 0}
                  >
                    {revoking ? "Signing out…" : "Sign out other sessions"}
                  </Button>
                  <p className="text-xs text-muted">
                    Signing out other sessions keeps this browser signed in and ends access from other devices.
                  </p>
                </>
              ) : (
                <p className="text-sm text-muted">
                  This session uses the deployment API token. Browser sessions are created by password accounts.
                </p>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title={
                <span className="flex items-center gap-2">
                  {theme === "dark" ? (
                    <Moon className="size-[18px] text-accent" strokeWidth={1.8} aria-hidden="true" />
                  ) : (
                    <Sun className="size-[18px] text-accent" strokeWidth={1.8} aria-hidden="true" />
                  )}
                  Appearance
                </span>
              }
              description="Saved in this browser and applied across every screen."
            />
            <CardBody>
              <div className="grid grid-cols-2 gap-2" role="group" aria-label="Theme">
                <Button
                  variant={theme === "light" ? "primary" : "secondary"}
                  size="sm"
                  aria-pressed={theme === "light"}
                  onClick={() => setTheme("light")}
                >
                  <Sun className="size-4" strokeWidth={1.8} aria-hidden="true" /> Light mode
                </Button>
                <Button
                  variant={theme === "dark" ? "primary" : "secondary"}
                  size="sm"
                  aria-pressed={theme === "dark"}
                  onClick={() => setTheme("dark")}
                >
                  <Moon className="size-4" strokeWidth={1.8} aria-hidden="true" /> Dark mode
                </Button>
              </div>
            </CardBody>
          </Card>
        </div>
      </div>

      {canAdmin ? (
        <p className="mt-4 text-xs text-muted">
          Application settings are available to administrators from the profile menu.
        </p>
      ) : null}
    </div>
  );
}

function AccountDetail({ label, value, compact = false }: { label: string; value: string; compact?: boolean }) {
  return (
    <div>
      <dt className={compact ? "text-[0.6875rem] font-medium uppercase tracking-[0.08em] text-subtle" : "text-xs text-muted"}>
        {label}
      </dt>
      <dd className={compact ? "mt-0.5 text-xs text-fg" : "mt-0.5 font-medium text-fg"}>{value}</dd>
    </div>
  );
}
