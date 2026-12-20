package remediate

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	_ "modernc.org/sqlite"
)

func p21Store(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	st, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	return st
}

func p21Report(id, host string, finished time.Time, finding bool) model.Report {
	complete := true
	finished = finished.UTC()
	rep := model.Report{
		ReportID: id,
		Metadata: model.ScanMetadata{
			Host:       host,
			Mode:       "local",
			Complete:   &complete,
			StartedAt:  finished.Add(-time.Minute),
			FinishedAt: &finished,
		},
	}
	if finding {
		rep.Findings = []model.Finding{{
			VulnerabilityID:  "CVE-2026-0001",
			Product:          "openssl",
			InstalledVersion: "1.0",
			Ecosystem:        "deb",
			Severity:         "high",
			Asset:            host,
		}}
	}
	return rep
}

// An older report delivered after a newer one must not create findings or move
// newer work toward verification.
func TestOlderReportIsSkippedAfterNewerReport(t *testing.T) {
	st := p21Store(t)
	policy := DefaultPolicy()
	ctx := context.Background()
	newer := p21Report("R-NEW", "web01", time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), true)
	created, _, _, moved, err := st.ReconcileReport(ctx, newer, []string{"web01"}, policy)
	if err != nil || created != 1 || len(moved) != 0 {
		t.Fatalf("newer reconcile: created=%d moved=%d err=%v", created, len(moved), err)
	}
	older := p21Report("R-OLD", "web01", time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC), false)
	created, _, _, moved, err = st.ReconcileReport(ctx, older, []string{"web01"}, policy)
	if err != nil || created != 0 || len(moved) != 0 {
		t.Fatalf("older reconcile applied: created=%d moved=%d err=%v", created, len(moved), err)
	}
	items, err := st.List(ctx, Filter{Asset: "web01"}, policy)
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%v err=%v", items, err)
	}
	if items[0].State == StatePendingVerification || items[0].State == StateResolved {
		t.Fatalf("older report moved item to %s", items[0].State)
	}
}

// A mismatch in any finding rolls back findings already written in the same
// report transaction.
func TestReconcileReportIsAtomicOnMismatch(t *testing.T) {
	st := p21Store(t)
	policy := DefaultPolicy()
	rep := p21Report("R-ATOMIC", "web02", time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), true)
	rep.Findings = append(rep.Findings, model.Finding{
		VulnerabilityID: "CVE-2026-0002", Product: "curl", InstalledVersion: "1", Ecosystem: "deb",
		Severity: "high", Asset: "other-host",
	})
	_, _, _, _, err := st.ReconcileReport(context.Background(), rep, []string{"web02"}, policy)
	if err == nil {
		t.Fatal("expected cross-host mismatch to fail")
	}
	items, err := st.List(context.Background(), Filter{Asset: "web02"}, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("partial reconcile committed %d items", len(items))
	}
}

// Case variants resolve to one asset spelling and one work item.
func TestCaseVariantAssetReusesExistingSpelling(t *testing.T) {
	st := p21Store(t)
	ctx := context.Background()
	if _, err := st.SetOwnership(ctx, Ownership{Asset: "Web03", Team: "platform", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy()
	rep := p21Report("R-CASE", "web03", time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), true)
	if _, _, _, _, err := st.ReconcileReport(ctx, rep, []string{"web03"}, policy); err != nil {
		t.Fatal(err)
	}
	items, err := st.List(ctx, Filter{Asset: "Web03"}, policy)
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%v err=%v", items, err)
	}
	if items[0].Asset != "Web03" || items[0].Team != "platform" {
		t.Fatalf("item asset/team = %q/%q", items[0].Asset, items[0].Team)
	}
}
