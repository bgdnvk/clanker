import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import ReportView from "../pages/ReportView";
import { ToastProvider } from "../components/ui/Toast";
import { mockApi } from "./helpers";

const REPORT = {
  schema_version: "1.0",
  report_id: "SCAN-WIN",
  metadata: {
    tool_version: "0.4.27",
    started_at: "2026-12-19T12:00:00Z",
    finished_at: "2026-12-19T12:01:00Z",
    mode: "agent",
    host: "win01",
    offline: false,
    complete: true,
    coverage: { packages_inspected: 4, packages_matched: 0, advisories_checked: 0, sources_used: [], limitations: [] },
  },
  inventory: { asset: {} },
  findings: [
    {
      finding_id: "FINDING-0001",
      product: "Windows 11 Pro",
      installed_version: "10.0.22631.5982",
      ecosystem: "Windows",
      vulnerability_id: "CVE-2025-59505",
      severity: "critical",
      affected: "confirmed_applicability",
      confidence: "high",
      cisa_kev: false,
      fixed_version: "KB5068865",
      required_build: "10.0.22631.6199",
      detection_method: "windows_build",
      risk_score: 80,
      source: "Microsoft Security Update Guide",
    },
  ],
  summary: { total: 1, by_severity: { critical: 1 }, by_affected: {}, kev_count: 0, actionable: 1, not_affected: 0 },
  windows_diagnostics: {
    assessed_at: "2026-12-19T12:00:00Z",
    product: "Windows 11 Pro",
    edition: "Professional",
    display_version: "23H2",
    architecture: "AMD64",
    support_status: "end_of_servicing",
    support_notes: ["Windows 11 Pro 23H2 is past its published end-of-servicing date (2025-11-11)"],
    build_number: "22631",
    ubr: 5982,
    full_build: "10.0.22631.5982",
    build_valid: true,
    installed_update_count: 4,
    missing_update_count: 0,
    wua_status: "ok",
    advisory_freshness: "fresh",
    advisory_documents: 24,
    advisory_oldest: "2025-Jan",
    advisory_newest: "2026-Dec",
    fixed_build_fixes: 1200,
    cves_evaluated: 4,
    cves_excluded: 3,
    confirmed_vulnerable: 1,
    wua_findings: 0,
    build_findings: 1,
    duplicate_evidence: 0,
    uncertain_assessments: 0,
    reopened: 1,
    remediated: 0,
    build_confidence: "high",
    warnings: ["Windows Update Agent reported no missing security updates, but build analysis found 1 CVE(s) fixed above installed build 10.0.22631.5982; build evidence takes precedence"],
    excluded: [
      {
        cve: "CVE-2025-59505",
        status: "superseded",
        reason: "Windows Update Agent reports KB5068865 missing, but installed build 10.0.22631.6199 already includes its fix",
        fixed_build: "10.0.22631.6199",
        kb: "KB5068865",
        method: "windows_update",
      },
    ],
  },
};

describe("Report Windows diagnostics", () => {
  it("shows build evidence, conflict warnings and per-CVE exclusion reasons", async () => {
    mockApi([["/api/reports/SCAN-WIN", REPORT]]);
    render(
      <ToastProvider>
        <ReportView id="SCAN-WIN" />
      </ToastProvider>,
    );

    expect(await screen.findByRole("heading", { name: "Windows scan diagnostics" })).toBeInTheDocument();
    expect(screen.getAllByText("10.0.22631.5982").length).toBeGreaterThan(0);
    expect(screen.getByText("22631 / 5982")).toBeInTheDocument();
    expect(screen.getByText("fresh")).toBeInTheDocument();
    expect(screen.getByText(/build evidence takes precedence/)).toBeInTheDocument();
    expect(screen.getByText(/windows_build · required build 10\.0\.22631\.6199/)).toBeInTheDocument();

    fireEvent.click(screen.getByText(/Excluded CVEs \(1\)/));
    expect(screen.getByText(/already includes its fix/)).toBeInTheDocument();
    expect(screen.getByText("superseded")).toBeInTheDocument();
    expect(screen.getByText("windows_update")).toBeInTheDocument();
  });
});
