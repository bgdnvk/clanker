package trends

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func testStore(t *testing.T) (*Store, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	st, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	st.Now = func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) }
	return st, db
}

func ptr(n int) *int { return &n }

func input(asset, scan string, at time.Time, total int, fps []string) SnapshotInput {
	return SnapshotInput{
		Asset: asset, ScanID: scan, CompletedAt: at, ScanStatus: ScanStatusCompleted,
		AssessmentComplete: true, Total: total, FindingFingerprints: fps, Reopened: ptr(0),
		ToolVersion: "1.0", AdvisoryVersion: "KEV=2026-12-01", Source: SourceScan,
	}
}

func TestSnapshotImmutabilityDuplicateAndIncompleteRejection(t *testing.T) {
	st, db := testStore(t)
	ctx := context.Background()
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	in := input("web01", "SCAN-1", t1, 2, []string{"a", "b"})
	created, err := st.Record(ctx, in)
	if err != nil || !created {
		t.Fatalf("Record = %v, %v", created, err)
	}
	// Retried processing must not create a duplicate snapshot.
	created, err = st.Record(ctx, in)
	if err != nil || created {
		t.Fatalf("duplicate Record = %v, %v", created, err)
	}
	// Incomplete assessments are refused rather than stored as successful.
	bad := input("web01", "SCAN-BAD", t1.Add(time.Hour), 5, nil)
	bad.AssessmentComplete = false
	if _, err := st.Record(ctx, bad); !errors.Is(err, ErrIncompleteAssessment) {
		t.Fatalf("incomplete Record err = %v", err)
	}
	bad = input("web01", "SCAN-BAD-2", t1.Add(time.Hour), 5, nil)
	bad.ScanStatus = "incomplete"
	if _, err := st.Record(ctx, bad); !errors.Is(err, ErrIncompleteAssessment) {
		t.Fatalf("incomplete status err = %v", err)
	}
	// Snapshots are immutable during normal operations.
	if _, err := db.Exec(`UPDATE asset_vulnerability_snapshots SET total = 99 WHERE scan_id = 'SCAN-1'`); err == nil {
		t.Fatal("UPDATE must be rejected by the immutable trigger")
	} else if !strings.Contains(strings.ToLower(err.Error()), "immutable") {
		t.Fatalf("unexpected UPDATE error: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM asset_vulnerability_snapshots WHERE scan_id = 'SCAN-1'`); err == nil {
		t.Fatal("DELETE must be rejected by the immutable trigger")
	}
	got, err := st.List(ctx, "web01", nil, nil)
	if err != nil || len(got) != 1 || got[0].Total != 2 {
		t.Fatalf("List = %+v, %v", got, err)
	}
}

func TestSnapshotDiffsContextChangesAndRangeOrdering(t *testing.T) {
	st, _ := testStore(t)
	ctx := context.Background()
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	t3 := t2.Add(24 * time.Hour)
	in1 := input("web01", "SCAN-1", t1, 2, []string{"a", "b"})
	in1.AdvisoryVersion, in1.ToolVersion = "A", "1.0"
	in1.Reopened = ptr(0)
	if _, err := st.Record(ctx, in1); err != nil {
		t.Fatal(err)
	}
	in2 := input("web01", "SCAN-2", t2, 2, []string{"b", "c"})
	in2.AdvisoryVersion, in2.ToolVersion = "B", "1.1"
	in2.Reopened = ptr(2)
	if _, err := st.Record(ctx, in2); err != nil {
		t.Fatal(err)
	}
	in3 := input("web01", "SCAN-3", t3, 0, nil)
	in3.AdvisoryVersion, in3.ToolVersion = "B", "1.1"
	in3.Reopened = ptr(0)
	if _, err := st.Record(ctx, in3); err != nil {
		t.Fatal(err)
	}
	// Another asset must never leak into this asset's history.
	other := input("web02", "SCAN-OTHER", t2, 9, []string{"x"})
	other.AdvisoryVersion, other.ToolVersion = "B", "1.1"
	if _, err := st.Record(ctx, other); err != nil {
		t.Fatal(err)
	}

	all, err := st.List(ctx, "web01", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].ScanID != "SCAN-1" || all[1].ScanID != "SCAN-2" || all[2].ScanID != "SCAN-3" {
		t.Fatalf("chronological order wrong: %+v", all)
	}
	if all[0].NewlyDetected != nil || all[0].Remediated != nil || all[0].NetChange != nil || all[0].Reopened == nil || *all[0].Reopened != 0 {
		t.Fatalf("first snapshot deltas should be unknown/null: %+v", all[0])
	}
	s2 := all[1]
	if s2.NewlyDetected == nil || *s2.NewlyDetected != 1 ||
		s2.Remediated == nil || *s2.Remediated != 1 ||
		s2.NetChange == nil || *s2.NetChange != 0 ||
		s2.Reopened == nil || *s2.Reopened != 2 {
		t.Fatalf("second snapshot diff = %+v", s2)
	}
	if !s2.AdvisoryChanged || !s2.DetectionChanged {
		t.Fatalf("context change flags missing: %+v", s2)
	}
	s3 := all[2]
	if s3.NewlyDetected == nil || *s3.NewlyDetected != 0 ||
		s3.Remediated == nil || *s3.Remediated != 2 ||
		s3.NetChange == nil || *s3.NetChange != -2 {
		t.Fatalf("third snapshot diff = %+v", s3)
	}
	if s3.AdvisoryChanged || s3.DetectionChanged {
		t.Fatalf("unchanged context flagged: %+v", s3)
	}

	// Range filtering and bounds are inclusive and chronological.
	from, to := t2, t3
	windowed, err := st.List(ctx, "web01", &from, &to)
	if err != nil || len(windowed) != 2 || windowed[0].ScanID != "SCAN-2" {
		t.Fatalf("windowed = %+v, %v", windowed, err)
	}
	avail, err := st.Available(ctx, "web01")
	if err != nil || avail.TotalSnapshots != 3 || avail.FirstScanAt == nil || avail.LastScanAt == nil {
		t.Fatalf("available = %+v, %v", avail, err)
	}
	otherList, _ := st.List(ctx, "web02", nil, nil)
	if len(otherList) != 1 || otherList[0].Asset != "web02" {
		t.Fatalf("asset isolation failed: %+v", otherList)
	}
}

func TestFromReportAggregatesSeverityAndSkipsIncomplete(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	complete := true
	rep := model.Report{
		ReportID: "SCAN-SEVERITY",
		Metadata: model.ScanMetadata{
			Complete: &complete, Host: "web01", ToolVersion: "1.2.3",
			StartedAt: now.Add(-time.Minute), FinishedAt: &now, Mode: "local",
			FeedFreshness: []model.FeedState{{Source: "KEV", LastSync: &now, Records: 10}},
		},
		Findings: []model.Finding{
			{VulnerabilityID: "CVE-1", Severity: "critical", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityConfirmed, CISAKEV: true, IdentityKey: "x"},
			{VulnerabilityID: "CVE-2", Severity: "high", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityConfirmed},
			{VulnerabilityID: "CVE-3", Severity: "Important", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityPotential},
			{VulnerabilityID: "CVE-4", Severity: "medium", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityConfirmed},
			{VulnerabilityID: "CVE-5", Severity: "low", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityConfirmed},
			{VulnerabilityID: "CVE-6", Severity: "none", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityConfirmed},
			{VulnerabilityID: "CVE-7", Severity: "weird", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityConfirmed},
			{VulnerabilityID: "CVE-8", Severity: "critical", Ecosystem: "Debian:12", Product: "a", InstalledVersion: "1", Affected: model.ApplicabilityNotAffected},
		},
	}
	in, ok := FromReport(rep, BuildOptions{CompletedAt: now, Reopened: ptr(1)})
	if !ok {
		t.Fatal("complete report should produce a snapshot")
	}
	if in.Total != 7 || in.Critical != 1 || in.High != 1 || in.Medium != 1 || in.Low != 1 || in.Informational != 1 || in.Unknown != 2 || in.KEVCount != 1 {
		t.Fatalf("severity aggregation = %+v", in)
	}
	if in.AdvisoryVersion == "" || in.DetectionPolicyVersion == "" || in.ToolVersion != "1.2.3" || in.Reopened == nil || *in.Reopened != 1 {
		t.Fatalf("metadata not captured: %+v", in)
	}
	// Incomplete reports never yield a snapshot.
	notComplete := false
	rep.Metadata.Complete = &notComplete
	if _, ok := FromReport(rep, BuildOptions{CompletedAt: now}); ok {
		t.Fatal("incomplete report must not produce a snapshot")
	}
	rep.Metadata.Complete = &complete
	rep.Metadata.Errors = []string{"inventory failed"}
	if _, ok := FromReport(rep, BuildOptions{CompletedAt: now}); ok {
		t.Fatal("report with errors must not produce a snapshot")
	}
	rep.Metadata.Errors = nil
	rep.Metadata.EvidenceCompleteness = map[string]model.ScopeCompleteness{"packages": {Complete: false}}
	if _, ok := FromReport(rep, BuildOptions{CompletedAt: now}); ok {
		t.Fatal("report with an incomplete evidence scope must not produce a snapshot")
	}
}

func TestZeroVulnerabilitySnapshotAndBackfill(t *testing.T) {
	st, db := testStore(t)
	ctx := context.Background()
	// Minimal copies of the server tables needed by BackfillFromRuns.
	if _, err := db.Exec(`CREATE TABLE runs (
		id TEXT PRIMARY KEY, host TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
		record TEXT NOT NULL, report TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	complete := true
	incomplete := false
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	mk := func(id string, at time.Time, findings []model.Finding, ok bool) (model.RunRecord, []byte) {
		flag := ok
		_ = flag
		rep := model.Report{
			SchemaVersion: "1.0", ReportID: id,
			Metadata: model.ScanMetadata{Host: "web01", StartedAt: at.Add(-time.Minute), FinishedAt: &at,
				ToolVersion: "1.0", Complete: &complete},
			Findings: findings,
		}
		if !ok {
			rep.Metadata.Complete = &incomplete
		}
		rec := model.RunRecord{ID: id, Host: "web01", StartedAt: rep.Metadata.StartedAt, FinishedAt: at,
			Complete: rep.Metadata.Complete, FindingCount: len(findings)}
		payload, _ := json.Marshal(rep)
		return rec, payload
	}
	r1, p1 := mk("SCAN-1", t1, nil, true) // zero-vulnerability complete assessment
	r2, p2 := mk("SCAN-2", t2, []model.Finding{{VulnerabilityID: "CVE-1", Severity: "high", Affected: model.ApplicabilityConfirmed}}, true)
	rbad, pbad := mk("SCAN-BAD", t2.Add(time.Hour), []model.Finding{{VulnerabilityID: "CVE-X", Severity: "high"}}, false)
	for _, row := range []struct {
		rec model.RunRecord
		rep []byte
	}{{r1, p1}, {r2, p2}, {rbad, pbad}} {
		recJSON, _ := json.Marshal(row.rec)
		if _, err := db.Exec(`INSERT INTO runs VALUES (?,?,?,?,?,?)`,
			row.rec.ID, row.rec.Host, row.rec.StartedAt.Format(time.RFC3339), row.rec.FinishedAt.Format(time.RFC3339),
			string(recJSON), string(row.rep)); err != nil {
			t.Fatal(err)
		}
	}
	created, err := st.BackfillFromRuns(ctx)
	if err != nil || created != 2 {
		t.Fatalf("BackfillFromRuns = %d, %v", created, err)
	}
	// Idempotent: second pass adds nothing.
	if n, err := st.BackfillFromRuns(ctx); err != nil || n != 0 {
		t.Fatalf("second backfill = %d, %v", n, err)
	}
	list, err := st.List(ctx, "web01", nil, nil)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if list[0].Total != 0 || list[0].ScanID != "SCAN-1" || list[0].Source != SourceBackfill {
		t.Fatalf("zero-vulnerability snapshot = %+v", list[0])
	}
	if list[0].Reopened != nil || list[1].Reopened != nil {
		t.Fatalf("historical backfill reopen metric should be unknown/null: %+v", list)
	}
	if list[1].NewlyDetected == nil || *list[1].NewlyDetected != 1 || list[1].Remediated == nil || *list[1].Remediated != 0 {
		t.Fatalf("backfill diff = %+v", list[1])
	}
}

func TestNewIsAdditiveOnExistingDatabaseAndSnapshotsPersist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "intel.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an older cache that predates the trend snapshot table.
	if _, err := db.Exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, host TEXT NOT NULL, started_at TEXT NOT NULL,
		finished_at TEXT NOT NULL, record TEXT NOT NULL, report TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO runs VALUES ('OLD','legacy-host','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','{}','{}')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	db2, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := New(db2)
	if err != nil {
		t.Fatalf("New on legacy db: %v", err)
	}
	// A second New is idempotent and preserves existing rows/tables.
	st2, err := New(db2)
	if err != nil {
		t.Fatalf("second New: %v", err)
	}
	var runs int
	if err := db2.QueryRow(`SELECT COUNT(*) FROM runs`).Scan(&runs); err != nil || runs != 1 {
		t.Fatalf("legacy rows not preserved: %d %v", runs, err)
	}
	ctx := context.Background()
	in := input("legacy-host", "SCAN-NEW", time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), 1, []string{"a"})
	if created, err := st.Record(ctx, in); err != nil || !created {
		t.Fatalf("record = %v %v", created, err)
	}
	_ = db2.Close()
	db3, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db3.Close()
	st3, err := New(db3)
	if err != nil {
		t.Fatal(err)
	}
	list, err := st3.List(ctx, "legacy-host", nil, nil)
	if err != nil || len(list) != 1 || list[0].Total != 1 {
		t.Fatalf("persisted snapshots = %+v, %v", list, err)
	}
	_ = st2
}
