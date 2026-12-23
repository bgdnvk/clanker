import { Suspense, lazy } from "react";
import { AppShell } from "./components/AppShell";
import { ToastProvider } from "./components/ui/Toast";
import { LoadingBlock } from "./components/ui/Feedback";
import { matchRoute, usePathname } from "./lib/router";

// Route-level code splitting keeps the initial dashboard bundle small; each
// screen (and its charts/settings panels) loads on first visit.
const Login = lazy(() => import("./pages/Login"));
const Overview = lazy(() => import("./pages/Overview"));
const Assets = lazy(() => import("./pages/Assets"));
const AssetDetail = lazy(() => import("./pages/AssetDetail"));
const Vulnerabilities = lazy(() => import("./pages/Vulnerabilities"));
const Scans = lazy(() => import("./pages/Scans"));
const NewScan = lazy(() => import("./pages/NewScan"));
const ReportView = lazy(() => import("./pages/ReportView"));
const Settings = lazy(() => import("./pages/Settings"));
const Account = lazy(() => import("./pages/Account"));
const Remediation = lazy(() => import("./pages/Remediation"));
const Fleet = lazy(() => import("./pages/Fleet"));

function Routes() {
  const pathname = usePathname();

  if (pathname === "/" || pathname === "") return <Overview />;
  if (pathname === "/assets") return <Assets />;
  const asset = matchRoute("/assets/:host", pathname);
  if (asset) return <AssetDetail host={asset.host} />;
  if (pathname === "/vulnerabilities") return <Vulnerabilities />;
  if (pathname === "/scans") return <Scans />;
  if (pathname === "/scans/new") return <NewScan />;
  if (pathname === "/fleet") return <Fleet />;
  if (pathname === "/remediation") return <Remediation />;
  // Old bookmarks keep working: ownership moved inside Remediation, reports inside Scans.
  if (pathname === "/ownership") return <Remediation initialTab="ownership" />;
  if (pathname === "/reports") return <Scans initialTab="reports" />;
  const report = matchRoute("/reports/:id", pathname);
  if (report) return <ReportView id={report.id} />;
  if (pathname === "/settings") return <Settings />;
  if (pathname === "/account" || pathname === "/profile") return <Account />;

  return (
    <div className="mx-auto max-w-lg py-16 text-center">
      <h1 className="text-lg font-semibold">Page not found</h1>
      <p className="mt-1 text-sm text-muted">The address {pathname} does not match any screen.</p>
      <a href="/" className="mt-4 inline-block text-sm text-accent underline underline-offset-2">
        Back to overview
      </a>
    </div>
  );
}

function RouteFallback() {
  return (
    <div className="mx-auto max-w-4xl">
      <LoadingBlock label="Loading screen" />
    </div>
  );
}

export default function App() {
  const pathname = usePathname();
  // The sign-in screen renders outside the shell: it has no navigation, and it
  // must be reachable before a session exists.
  if (pathname === "/login") {
    return (
      <ToastProvider>
        <Suspense fallback={<RouteFallback />}>
          <Login />
        </Suspense>
      </ToastProvider>
    );
  }
  return (
    <ToastProvider>
      <AppShell>
        <Suspense fallback={<RouteFallback />}>
          <Routes />
        </Suspense>
      </AppShell>
    </ToastProvider>
  );
}
