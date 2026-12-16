import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import IntelligenceSync from "../components/IntelligenceSync";
import { mockApi } from "./helpers";
import type { IntelSyncSource } from "../lib/api";

const baseSource: IntelSyncSource = {
  source: "",
  name: "",
  description: "",
  depends_on: "",
  status: "not_initialized",
  percent: -1,
  bytes: 0,
  expected_bytes: 0,
  records: 0,
  expected_records: 0,
  dataset_records: 0,
  dataset_available: false,
  freshness: "never",
};

function sources(): IntelSyncSource[] {
  return [
    { ...baseSource, source: "kev", name: "CISA KEV", description: "Known exploited vulnerabilities.", depends_on: "all assessments", status: "up_to_date", freshness: "current", dataset_records: 1808, dataset_available: true, last_success: "2026-11-28T12:00:00Z" },
    { ...baseSource, source: "epss", name: "FIRST EPSS", description: "Exploitation probability scores.", depends_on: "all assessments", status: "up_to_date", freshness: "current", dataset_records: 413901, dataset_available: true, last_success: "2026-11-28T12:00:00Z" },
    { ...baseSource, source: "nvd", name: "NVD CVE/CPE", description: "CVE records and the CPE dictionary.", depends_on: "application assessments", status: "up_to_date", freshness: "current", dataset_records: 433000, dataset_available: true, last_success: "2026-11-28T12:00:00Z" },
    { ...baseSource, source: "msrc", name: "Microsoft advisories", description: "KB-to-CVE mapping.", depends_on: "Windows assessments", status: "up_to_date", freshness: "current", dataset_records: 9825, dataset_available: true, last_success: "2026-11-28T12:00:00Z" },
    { ...baseSource, source: "osv", name: "OSV advisories", description: "Fetched per assessment.", depends_on: "Linux assessments", status: "on_demand", freshness: "n_a", dataset_records: 120 },
  ];
}

function view(overrides: Record<string, unknown> = {}) {
  return {
    sources: sources(),
    running: 0,
    up_to_date: 4,
    stale: 0,
    failed: 0,
    never_synced: 0,
    readiness: { ready: true, notes: [] },
    updated_at: "2026-11-28T15:10:00Z",
    ...overrides,
  };
}

describe("IntelligenceSync", () => {
  it("answers the one question: all sources up to date", async () => {
    mockApi([
      ["/api/intel/sync", view()],
      ["/api/intel/sync/history", { items: [], total: 0 }],
    ]);
    render(<IntelligenceSync />);

    expect(await screen.findByText("All vulnerability intelligence is up to date")).toBeInTheDocument();
    expect(screen.getByText("Per assessment")).toBeInTheDocument();
    expect(screen.getByText(/Fetched per assessment · 120 cached/)).toBeInTheDocument();
    // The simplified UI has no per-source action buttons.
    expect(screen.queryByRole("button", { name: /Sync now/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Cancel/ })).toBeNull();
  });

  it("shows real progress for the running source, not fabricated numbers", async () => {
    const runningSources = sources();
    runningSources[2] = {
      ...runningSources[2],
      status: "downloading", stage: "downloading", percent: 68,
      bytes: 356515840, expected_bytes: 524288000,
      records: 125000, expected_records: 200000,
      job_id: "JOB-1", trigger: "scheduled", actor: "system",
      started_at: "2026-11-28T15:00:00Z",
    };
    mockApi([
      ["/api/intel/sync", view({ sources: runningSources, running: 1 })],
      ["/api/intel/sync/history", { items: [], total: 0 }],
    ]);
    render(<IntelligenceSync />);

    expect(await screen.findByText("Updating vulnerability intelligence…")).toBeInTheDocument();
    expect(screen.getByText("Updating: downloading")).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "NVD CVE/CPE progress" })).toHaveAttribute("aria-valuenow", "68");
    expect(screen.getByText(/340 MB/)).toBeInTheDocument();
    expect(screen.getByText(/downloaded of 500 MB/)).toBeInTheDocument();
    expect(screen.getByText(/125,000 records of 200,000 processed/)).toBeInTheDocument();
    // While running, Cancel is available; Sync now is still absent.
    expect(screen.getByRole("button", { name: /Cancel NVD CVE\/CPE update/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Sync now/ })).toBeNull();
  });

  it("surfaces failures with their error and an overall needs-attention line", async () => {
    const failing = sources();
    failing[3] = {
      ...failing[3],
      status: "failed", freshness: "stale",
      last_error: "HTTP 503 from the update guide",
    };
    mockApi([
      ["/api/intel/sync", view({
        sources: failing,
        failed: 1,
        readiness: { ready: false, notes: ["Microsoft advisories is stale: Windows assessments may miss recent data"] },
      })],
      ["/api/intel/sync/history", { items: [], total: 0 }],
    ]);
    render(<IntelligenceSync />);

    expect(await screen.findByText("1 of 5 sources need attention")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(screen.getByText(/HTTP 503 from the update guide/)).toBeInTheDocument();
    expect(screen.getByText(/Windows assessments may miss recent data/)).toBeInTheDocument();
    expect(screen.getByText(/Stale or failed sources mean recent vulnerabilities may be missing/)).toBeInTheDocument();
  });
});
