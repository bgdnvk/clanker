package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func saveWindowsReport(t *testing.T, srv *Server, rep model.Report, finished time.Time) {
	t.Helper()
	payload, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	rec := model.RunRecord{
		ID: rep.ReportID, Host: rep.Metadata.Host, StartedAt: finished.Add(-time.Minute), FinishedAt: finished,
		FindingIDs: reportFingerprintsForTest(rep.Findings), FindingCount: len(rep.Findings),
	}
	if err := srv.store.SaveRun(context.Background(), rec, payload); err != nil {
		t.Fatalf("save report %s: %v", rep.ReportID, err)
	}
}

func reportFingerprintsForTest(findings []model.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, model.FindingFingerprint(f))
	}
	return out
}

func storedWindowsDiagnostics(t *testing.T, srv *Server, reportID string) *model.WindowsDiagnostics {
	t.Helper()
	raw, err := srv.store.ReportByID(context.Background(), reportID)
	if err != nil {
		t.Fatalf("read report %s: %v", reportID, err)
	}
	var rep model.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	return rep.WindowsDiagnostics
}

func windowsLifecycleFinding(build string) model.Finding {
	return model.Finding{
		FindingID: "F-1", Asset: "win01", Ecosystem: "Windows", Product: "Windows 11 Pro",
		InstalledVersion: build, VulnerabilityID: "CVE-2025-59505", Severity: "critical",
		FixedVersion: "KB5068865", DetectionMethod: "windows_build", RequiredBuild: "10.0.22631.6199",
		IdentityKey: "windows-os",
		Evidence:    []model.Evidence{{Kind: "windows_build", Source: "registry", Detail: "build " + build}},
		Explanation: "Installed build below fixed build",
	}
}

func windowsLifecycleReport(id, build string, vulnerable, scopesComplete bool) model.Report {
	complete := scopesComplete
	rep := model.Report{
		SchemaVersion: "1.0", ReportID: id,
		Metadata: model.ScanMetadata{
			Host: "win01", Complete: &complete,
			EvidenceCompleteness: map[string]model.ScopeCompleteness{
				string(model.EvidenceScopeWindowsBuild):   {Complete: scopesComplete},
				string(model.EvidenceScopeWindowsUpdates): {Complete: scopesComplete},
			},
		},
		WindowsDiagnostics: &model.WindowsDiagnostics{
			FullBuild: build, BuildValid: true, ConfirmedVulnerable: 0, AdvisoryFreshness: "fresh",
		},
	}
	if vulnerable {
		rep.Findings = []model.Finding{windowsLifecycleFinding(build)}
		rep.WindowsDiagnostics.ConfirmedVulnerable = 1
	}
	return rep
}

// TestWindowsLifecycleReopensWithoutDuplicates walks the KB install/uninstall
// lifecycle using build-correlated Windows findings and checks that state and
// diagnostics transitions work without creating duplicate remediation items.
func TestWindowsLifecycleReopensWithoutDuplicates(t *testing.T) {
	srv, _ := newTestServer(t)
	baseTime := time.Date(2026, 11, 13, 13, 0, 0, 0, time.UTC)
	ctx := context.Background()

	// 1. Vulnerable endpoint (build 5982) is scanned.
	rep1 := windowsLifecycleReport("W1", "10.0.22631.5982", true, true)
	saveWindowsReport(t, srv, rep1, baseTime)
	if r, m := srv.reconcileReport(rep1); r != 0 || m != 0 {
		t.Fatalf("first scan reopen=%d remediated=%d", r, m)
	}
	items, err := srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%d err=%v", len(items), err)
	}
	itemID := items[0].ID
	if items[0].State == remediate.StateResolved || items[0].State == remediate.StatePendingVerification {
		t.Fatalf("new finding has unexpected state %s", items[0].State)
	}

	// 2. Security update installed (build 6199): finding disappears -> pending verification.
	rep2 := windowsLifecycleReport("W2", "10.0.22631.6199", false, true)
	saveWindowsReport(t, srv, rep2, baseTime.Add(1*time.Minute))
	reopened, remediated := srv.reconcileReport(rep2)
	if reopened != 0 || remediated != 1 {
		t.Fatalf("patched scan reopened=%d remediated=%d", reopened, remediated)
	}
	item, _ := srv.remediate.Get(itemID)
	if item.State != remediate.StatePendingVerification {
		t.Fatalf("patched scan item state = %s", item.State)
	}
	if d := storedWindowsDiagnostics(t, srv, "W2"); d == nil || d.Remediated != 1 || d.Reopened != 0 {
		t.Fatalf("stored W2 diagnostics = %+v", d)
	}

	// 3. Security update uninstalled: same logical finding reopens at a different
	// build, with no duplicate item (the identity is build-independent).
	rep3 := windowsLifecycleReport("W3", "10.0.22631.5970", true, true)
	saveWindowsReport(t, srv, rep3, baseTime.Add(2*time.Minute))
	reopened, remediated = srv.reconcileReport(rep3)
	if reopened != 1 || remediated != 0 {
		t.Fatalf("uninstalled scan reopened=%d remediated=%d", reopened, remediated)
	}
	items, _ = srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if len(items) != 1 {
		t.Fatalf("reopened vulnerability created a duplicate item: %d items", len(items))
	}
	item, _ = srv.remediate.Get(itemID)
	if item.State != remediate.StateDetected || !strings.Contains(item.Notes, "reopened") {
		t.Fatalf("reopened item state=%s notes=%q", item.State, item.Notes)
	}
	if d := storedWindowsDiagnostics(t, srv, "W3"); d == nil || d.Reopened != 1 {
		t.Fatalf("stored W3 diagnostics = %+v", d)
	}

	// 4. Update reinstalled (build 6199): verified resolved.
	rep4 := windowsLifecycleReport("W4", "10.0.22631.6199", false, true)
	saveWindowsReport(t, srv, rep4, baseTime.Add(3*time.Minute))
	reopened, remediated = srv.reconcileReport(rep4)
	if reopened != 0 || remediated != 1 {
		t.Fatalf("reinstalled scan reopened=%d remediated=%d", reopened, remediated)
	}
	if _, err := srv.remediate.MarkVerified(ctx, itemID, "W4"); err != nil {
		t.Fatalf("MarkVerified: %v", err)
	}
	item, _ = srv.remediate.Get(itemID)
	if item.State != remediate.StateResolved {
		t.Fatalf("verified item state = %s", item.State)
	}

	// 5. Uninstall again: resolved item reopens, still one item.
	rep5 := windowsLifecycleReport("W5", "10.0.22631.5960", true, true)
	saveWindowsReport(t, srv, rep5, baseTime.Add(4*time.Minute))
	reopened, _ = srv.reconcileReport(rep5)
	if reopened != 1 {
		t.Fatalf("second uninstall reopened=%d", reopened)
	}
	items, _ = srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if len(items) != 1 || items[0].ID != itemID || items[0].State != remediate.StateDetected {
		t.Fatalf("second reopen items = %+v", items)
	}
}

func TestIncompleteWindowsScanDoesNotMarkFindingsRemediated(t *testing.T) {
	srv, _ := newTestServer(t)
	baseTime := time.Date(2026, 11, 13, 13, 0, 0, 0, time.UTC)
	ctx := context.Background()
	rep1 := windowsLifecycleReport("I1", "10.0.22631.5982", true, true)
	saveWindowsReport(t, srv, rep1, baseTime)
	srv.reconcileReport(rep1)
	items, _ := srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if len(items) != 1 {
		t.Fatalf("seed items = %d", len(items))
	}
	// A scan whose Windows evidence scope is incomplete reports no finding but
	// must not move the item toward resolution.
	rep2 := windowsLifecycleReport("I2", "10.0.23000.1", false, false)
	saveWindowsReport(t, srv, rep2, baseTime.Add(time.Minute))
	reopened, remediated := srv.reconcileReport(rep2)
	if reopened != 0 || remediated != 0 {
		t.Fatalf("incomplete scan reopened=%d remediated=%d", reopened, remediated)
	}
	item, _ := srv.remediate.Get(items[0].ID)
	if item.State != items[0].State {
		t.Fatalf("incomplete scan changed state from %s to %s", items[0].State, item.State)
	}
}

func TestLegacyBuildKeyedWindowsRemediationItemIsReused(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	legacy := windowsLifecycleFinding("10.0.22631.5982")
	legacy.IdentityKey = "" // pre-stabilisation finding: key included the build
	rep1 := model.Report{ReportID: "L1", Metadata: model.ScanMetadata{Host: "win01"}, Findings: []model.Finding{legacy}}
	if _, _, _, err := srv.remediate.Reconcile(rep1, remediate.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	items, _ := srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if len(items) != 1 {
		t.Fatalf("seed items = %d", len(items))
	}
	oldID := items[0].ID
	current := windowsLifecycleFinding("10.0.22631.6199")
	rep2 := model.Report{ReportID: "L2", Metadata: model.ScanMetadata{Host: "win01"}, Findings: []model.Finding{current}}
	if created, _, _, err := srv.remediate.Reconcile(rep2, remediate.DefaultPolicy()); err != nil || created != 0 {
		t.Fatalf("legacy reconcile created=%d err=%v", created, err)
	}
	items, _ = srv.remediate.List(ctx, remediate.Filter{}, remediate.DefaultPolicy())
	if len(items) != 1 || items[0].ID != oldID {
		t.Fatalf("legacy item duplicated: %+v", items)
	}
	if items[0].FindingKey != remediate.FindingKey("win01", current) {
		t.Fatalf("finding key not migrated to stable identity: %q", items[0].FindingKey)
	}
}
