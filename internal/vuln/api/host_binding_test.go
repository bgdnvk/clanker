package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func TestAgentReportRejectsCrossHostFindingAsset(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "hostA")
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	rep := model.Report{
		SchemaVersion: "1", ReportID: "TAMPER-1",
		Metadata: model.ScanMetadata{Host: "hostA", Mode: "local", StartedAt: now, FinishedAt: &now},
		Findings: []model.Finding{{
			Asset: "hostB", VulnerabilityID: "CVE-2026-8888", Product: "openssl",
			InstalledVersion: "3.0.1", Ecosystem: "Debian:12", Severity: "high",
			Affected: model.ApplicabilityConfirmed,
		}},
	}
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	rec := request(t, h, "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
		t.Fatalf("cross-host report = %d, want 400/403: %s", rec.Code, rec.Body.String())
	}
	items, err := srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil || len(items) != 0 {
		t.Fatalf("cross-host report created remediation items: %+v %v", items, err)
	}
}

func TestAbsenceReconciliationDoesNotTouchOtherHosts(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	mk := func(host, id, cve string) model.Report {
		return model.Report{ReportID: id,
			Metadata: model.ScanMetadata{Host: host, Complete: declaredComplete()},
			Findings: []model.Finding{{
				FindingID: "F-" + id, Asset: host, Ecosystem: "Ubuntu", Product: "openssl",
				InstalledVersion: "3.0.1", VulnerabilityID: cve, Severity: "high",
				FixedVersion: "3.0.13", Affected: model.ApplicabilityConfirmed,
			}},
		}
	}
	srv.reconcileReport(mk("hostB", "B1", "CVE-2026-8890"))
	before, err := srv.remediate.List(ctx, remediate.Filter{Asset: "hostB"}, remediate.DefaultPolicy())
	if err != nil || len(before) != 1 {
		t.Fatalf("hostB seed: %+v %v", before, err)
	}
	// A complete report for hostA with no findings must not move hostB.
	empty := model.Report{ReportID: "A1", Metadata: model.ScanMetadata{Host: "hostA", Complete: declaredComplete()}}
	_, moved := srv.reconcileReport(empty)
	if moved != 0 {
		t.Fatalf("hostA report moved %d unrelated items", moved)
	}
	after, err := srv.remediate.List(ctx, remediate.Filter{Asset: "hostB"}, remediate.DefaultPolicy())
	if err != nil || len(after) != 1 || after[0].State != before[0].State {
		t.Fatalf("hostB state changed by hostA report: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestLegacyEndpointMismatchIsReclassifiedWithoutMutatingTarget(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	seed := model.Report{ReportID: "B-SEED",
		Metadata: model.ScanMetadata{Host: "hostB", Complete: declaredComplete()},
		Findings: []model.Finding{{
			FindingID: "F-B", Asset: "hostB", Ecosystem: "Ubuntu", Product: "openssl",
			InstalledVersion: "3.0.1", VulnerabilityID: "CVE-2026-8891", Severity: "high",
			FixedVersion: "3.0.13", Affected: model.ApplicabilityConfirmed,
		}},
	}
	srv.reconcileReport(seed)
	before, _ := srv.remediate.List(ctx, remediate.Filter{Asset: "hostB"}, remediate.DefaultPolicy())
	if len(before) != 1 {
		t.Fatalf("seed items = %+v", before)
	}
	// Historical malformed endpoint report: metadata hostA, finding asset hostB.
	bad := model.Report{ReportID: "BAD-1",
		Metadata: model.ScanMetadata{Host: "hostA", Complete: declaredComplete()},
		Findings: []model.Finding{{
			FindingID: "F-BAD", Asset: "hostB", Ecosystem: "Ubuntu", Product: "openssl",
			InstalledVersion: "3.0.1", VulnerabilityID: "CVE-2026-8891", Severity: "high",
			FixedVersion: "3.0.13", Affected: model.ApplicabilityConfirmed,
		}},
	}
	_, moved := srv.reconcileReport(bad)
	if moved != 0 {
		t.Fatalf("mismatched report moved %d items", moved)
	}
	after, _ := srv.remediate.List(ctx, remediate.Filter{Asset: "hostB"}, remediate.DefaultPolicy())
	if len(after) != 1 || after[0].State != before[0].State || after[0].ReportID != before[0].ReportID {
		t.Fatalf("reclassified report mutated hostB: before=%+v after=%+v", before, after)
	}
	// The historical finding is reclassified onto the report's own host, never
	// onto the host named inside the finding.
	onHostA, _ := srv.remediate.List(ctx, remediate.Filter{Asset: "hostA"}, remediate.DefaultPolicy())
	if len(onHostA) != 1 || onHostA[0].VulnerabilityID != "CVE-2026-8891" {
		t.Fatalf("historical finding was not reclassified to report host: %+v", onHostA)
	}
}

func TestNetworkReportAbsenceDoesNotMutateUnrelatedHostsAndRowAssetMatches(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	unrelated := model.Report{ReportID: "U-SEED",
		Metadata: model.ScanMetadata{Host: "10.0.0.9", Complete: declaredComplete()},
		Findings: []model.Finding{{
			FindingID: "F-U", Asset: "10.0.0.9", Ecosystem: "unknown", Product: "nginx",
			InstalledVersion: "1.18", VulnerabilityID: "CVE-2026-8892", Severity: "high",
			Affected: model.ApplicabilityConfirmed,
		}},
	}
	srv.reconcileReport(unrelated)
	before, _ := srv.remediate.List(ctx, remediate.Filter{Asset: "10.0.0.9"}, remediate.DefaultPolicy())

	netFinding := model.Finding{
		FindingID: "F-NET", Asset: "10.0.0.5", Ecosystem: "unknown", Product: "nginx",
		InstalledVersion: "1.18", VulnerabilityID: "CVE-2026-8893", Severity: "high",
		Affected: model.ApplicabilityConfirmed,
	}
	netRep := model.Report{ReportID: "NET-2",
		Metadata: model.ScanMetadata{Host: "scope:lan", Mode: "network", Complete: declaredComplete()},
		Findings: []model.Finding{netFinding},
	}
	if _, moved := srv.reconcileReport(netRep); moved != 0 {
		t.Fatalf("network absence reconciliation moved %d items", moved)
	}
	items, _ := srv.remediate.List(ctx, remediate.Filter{Asset: "10.0.0.5"}, remediate.DefaultPolicy())
	if len(items) != 1 || items[0].FindingKey != remediate.FindingKey("10.0.0.5", netFinding) {
		t.Fatalf("network remediation item = %+v", items)
	}
	after, _ := srv.remediate.List(ctx, remediate.Filter{Asset: "10.0.0.9"}, remediate.DefaultPolicy())
	if len(after) != 1 || after[0].State != before[0].State {
		t.Fatalf("network report mutated unrelated host: before=%+v after=%+v", before, after)
	}
	// The read-model row uses the same target asset principal as remediation.
	docFinding := findingDoc{
		FindingID: "F-NET", Asset: "10.0.0.5", Product: "nginx", InstalledVersion: "1.18",
		Ecosystem: "unknown", VulnerabilityID: "CVE-2026-8893", Severity: "high",
		Affected: string(model.ApplicabilityConfirmed), Source: "NVD",
	}
	row := toVulnRow("scope:lan", "NET-2", "network", docFinding)
	if row.Asset != "10.0.0.5" {
		t.Fatalf("network row asset = %q, want 10.0.0.5", row.Asset)
	}
	wantID := model.FindingStableID("10.0.0.5", model.Finding{
		Ecosystem: "unknown", Product: "nginx", InstalledVersion: "1.18", VulnerabilityID: "CVE-2026-8893",
	})
	if row.ID != wantID {
		t.Fatalf("network row identity = %q, want target-scoped %q", row.ID, wantID)
	}
	_ = json.Marshal
}
