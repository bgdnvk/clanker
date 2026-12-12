package intel

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func openEvidenceStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// TestSaveRunRefusesToOverwriteAnotherHost: a report ID belongs to the host
// that produced it. Another host reusing the ID must not replace the stored
// report (the unfixed upsert overwrote record and report but not host).
func TestSaveRunRefusesToOverwriteAnotherHost(t *testing.T) {
	st := openEvidenceStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	a := model.RunRecord{ID: "SCAN-SHARED", Host: "host-a", StartedAt: now, FinishedAt: now, FindingCount: 1}
	if err := st.SaveRun(ctx, a, reportJSON(t, "SCAN-SHARED", "host-a")); err != nil {
		t.Fatal(err)
	}
	b := model.RunRecord{ID: "SCAN-SHARED", Host: "host-b", StartedAt: now, FinishedAt: now, FindingCount: 9}
	if err := st.SaveRun(ctx, b, reportJSON(t, "SCAN-SHARED", "host-b")); err == nil {
		t.Fatal("a different host reusing a report ID must be refused")
	}
	rec, report, err := st.AssessmentByID(ctx, "SCAN-SHARED")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Host != "host-a" || report.Metadata.Host != "host-a" || rec.FindingCount != 1 {
		t.Fatalf("stored run changed owner: record host=%q report host=%q findings=%d", rec.Host, report.Metadata.Host, rec.FindingCount)
	}
}

func reportJSON(t *testing.T, id, host string) []byte {
	t.Helper()
	b, err := json.Marshal(model.Report{ReportID: id, Metadata: model.ScanMetadata{Host: host}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestLatestRunsPerHostIsDeterministicOnTies: two runs with the same finish
// time must yield one row per host, not a duplicate.
func TestLatestRunsPerHostIsDeterministicOnTies(t *testing.T) {
	st := openEvidenceStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, id := range []string{"SCAN-T1", "SCAN-T2"} {
		if err := st.SaveRun(ctx, model.RunRecord{ID: id, Host: "host-a", StartedAt: now, FinishedAt: now}, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.LatestRunsPerHost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("latest runs per host = %d rows for one host, want 1: %+v", len(rows), rows)
	}
}
