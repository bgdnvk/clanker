package api

import (
	"context"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

// TestAbsenceReconciliationNeedsDeclaredCoverage: a report that does not state
// its coverage proves nothing about what is absent, so its absences must not
// move a finding toward verification.
func TestAbsenceReconciliationNeedsDeclaredCoverage(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	finding := model.Finding{
		FindingID: "F-G", Asset: "web01", Ecosystem: "Ubuntu", Product: "openssl",
		InstalledVersion: "3.0.1", VulnerabilityID: "CVE-2026-0009",
		Severity: "high", FixedVersion: "3.0.13",
	}
	seeded := true
	srv.reconcileReport(model.Report{ReportID: "G1", Metadata: model.ScanMetadata{Host: "web01", Complete: &seeded},
		Findings: []model.Finding{finding}})
	before, err := srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil || len(before) != 1 {
		t.Fatalf("seed: %d %v", len(before), err)
	}

	// A rescan with no finding and NO declared coverage: nothing may change.
	srv.reconcileReport(model.Report{ReportID: "G2", Metadata: model.ScanMetadata{Host: "web01"}})
	after, _ := srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if len(after) != 1 || after[0].State != before[0].State {
		t.Fatalf("an undeclared-coverage rescan moved the item: before=%s after=%s", before[0].State, after[0].State)
	}
}

// declaredComplete is the coverage verdict of an assessment that ran every
// required check.
func declaredComplete() *bool {
	v := true
	return &v
}
