package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

// TestRescanVerificationWired pins the fix for the dead ReconcileAbsences
// path: a complete rescan that no longer reports a finding moves the item to
// pending verification, exactly as the remediation workflow promises.
func TestRescanVerificationWired(t *testing.T) {
	srv, _ := newTestServer(t)
	finding := model.Finding{
		FindingID: "F-1", Asset: "web01", Ecosystem: "Ubuntu", Product: "openssl",
		InstalledVersion: "3.0.1", VulnerabilityID: "CVE-2026-0001",
		Severity: "high", FixedVersion: "3.0.13",
	}
	rep1 := model.Report{ReportID: "S1", Metadata: model.ScanMetadata{Host: "web01"}, Findings: []model.Finding{finding}}
	if _, _, _, err := srv.remediate.Reconcile(rep1, remediate.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	items, err := srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil || len(items) != 1 {
		t.Fatalf("seed: %d %v", len(items), err)
	}

	// A complete rescan without the finding → pending verification.
	// A rescan that declares complete coverage: only then may absences count.
	declaredComplete := true
	rep2 := model.Report{ReportID: "S2", Metadata: model.ScanMetadata{Host: "web01", Complete: &declaredComplete}, Findings: []model.Finding{}}
	srv.reconcileReport(rep2)
	items, _ = srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if items[0].State != remediate.StatePendingVerification {
		t.Fatalf("complete rescan must move the item to pending verification, got %s", items[0].State)
	}

	// Reset to detected, then an INCOMPLETE rescan must change nothing.
	reappear := model.Report{ReportID: "S3", Metadata: model.ScanMetadata{Host: "web01"}, Findings: []model.Finding{finding}}
	srv.reconcileReport(reappear) // reopens
	items, _ = srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if items[0].State != remediate.StateDetected {
		t.Fatalf("reappearance must reopen, got %s", items[0].State)
	}
	bad := model.Report{
		ReportID: "S4", Metadata: model.ScanMetadata{
			Host: "web01", Errors: []string{"NVD intelligence has not been synchronized"},
		},
		Findings: []model.Finding{},
	}
	srv.reconcileReport(bad)
	items, _ = srv.remediate.List(context.Background(), remediate.Filter{}, remediate.DefaultPolicy())
	if items[0].State != remediate.StateDetected {
		t.Fatalf("an incomplete assessment must NOT move items toward resolution, got %s", items[0].State)
	}
}

// TestIncompleteScanJobIsNotDone pins the honest job status: a scan that
// completes with errors must show as failed, with the report still linked.
func TestIncompleteScanJobIsNotDone(t *testing.T) {
	srv, _ := newTestServer(t)
	oldRunScan := srv.opts.RunScan
	srv.opts.RunScan = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		rep := model.Report{
			SchemaVersion: "1.0", ReportID: "INC-1",
			Metadata: model.ScanMetadata{
				Host: "test", Mode: "local", StartedAt: time.Now().UTC(),
				Errors: []string{"intelligence unavailable"},
			},
			Inventory: model.Inventory{Asset: model.Asset{Hostname: "test"}},
		}
		return scan.Result{Report: rep, Incomplete: true}, nil
	}
	defer func() { srv.opts.RunScan = oldRunScan }()

	req := httptest.NewRequest("POST", "/api/scans", toJSONBody(t, map[string]any{
		"kind": "local", "offline": true,
	}))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("scan start: %d %s", rec.Code, rec.Body.String())
	}
	var started struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &started)

	deadline := time.Now().Add(10 * time.Second)
	var jobStatus, jobErr, reportID string
	for time.Now().Before(deadline) {
		var detail struct {
			Job struct {
				Status   string `json:"status"`
				Error    string `json:"error"`
				ReportID string `json:"report_id"`
			} `json:"job"`
		}
		r2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r2, httptest.NewRequest("GET", "/api/scans/"+started.ID, nil))
		if r2.Code == http.StatusOK {
			_ = json.Unmarshal(r2.Body.Bytes(), &detail)
			if detail.Job.Status == "failed" || detail.Job.Status == "done" {
				jobStatus, jobErr, reportID = detail.Job.Status, detail.Job.Error, detail.Job.ReportID
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if jobStatus != "failed" {
		t.Fatalf("incomplete scan must be a failed job, got %q", jobStatus)
	}
	if jobErr == "" || reportID != "INC-1" {
		t.Fatalf("the job must explain itself and keep the report link: %q %q", jobErr, reportID)
	}
}

func toJSONBody(t *testing.T, v any) *bytes.Reader {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}
