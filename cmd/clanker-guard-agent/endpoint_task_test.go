package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/api"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

// dashDo calls the dashboard API with the operator credential.
func dashDo(t *testing.T, base, method, path, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Guard-Token", "dash-token")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

// endpointHarness starts the real API, fleet and SQLite store on loopback and
// enrolls one endpoint through the same path an installer uses.
func endpointHarness(t *testing.T) (*httptest.Server, agent.Config, string) {
	t.Helper()
	return endpointHarnessForHost(t, "e2e-endpoint")
}

func endpointHarnessForHost(t *testing.T, host string) (*httptest.Server, agent.Config, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("CLANKER_GUARD_AGENT_CONFIG", filepath.Join(home, "agent.json"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	srv, err := api.New(api.Options{
		DisableBackgroundJobs: true,
		CachePath:             filepath.Join(home, "server-intel.db"),
		Token:                 "dash-token",
		ReleaseBase:           "https://example.invalid/releases/download/v0.4.16",
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })

	code, body := dashDo(t, ts.URL, http.MethodPost, "/api/agents/enroll-token", `{}`)
	if code != http.StatusOK {
		t.Fatalf("mint token = %d: %s", code, body)
	}
	var minted struct {
		EnrollToken string `json:"enroll_token"`
	}
	if err := json.Unmarshal(body, &minted); err != nil || minted.EnrollToken == "" {
		t.Fatalf("token: %v %s", err, body)
	}
	cfg, err := agent.New(ts.URL, "").Enroll(context.Background(), minted.EnrollToken, host, "linux", "0.4.16")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	cfg.Server = ts.URL
	cfg.AllowInsecureHTTP = true
	configPath := filepath.Join(home, "agent.json")
	if err := agent.SaveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	return ts, cfg, configPath
}

// queueAndClaim asks the operator for a scan and lets the endpoint claim it.
func queueAndClaim(t *testing.T, ts *httptest.Server, cfg agent.Config) *agent.Task {
	t.Helper()
	if code, body := dashDo(t, ts.URL, http.MethodPost, "/api/agents/"+cfg.AgentID+"/scan", ""); code != http.StatusAccepted && code != http.StatusOK {
		t.Fatalf("queue = %d: %s", code, body)
	}
	task, err := agent.New(cfg.Server, cfg.Token).ClaimTask(context.Background())
	if err != nil || task == nil {
		t.Fatalf("claim = %+v %v", task, err)
	}
	return task
}

// readTask returns what the operator sees for this endpoint's task.
func readTask(t *testing.T, ts *httptest.Server, agentID string) (status, reportID, note string) {
	t.Helper()
	_, body := dashDo(t, ts.URL, http.MethodGet, "/api/agents", "")
	var view struct {
		Fleet struct {
			Enrolled []struct {
				ID   string `json:"id"`
				Task *struct {
					Status   string `json:"status"`
					ReportID string `json:"report_id"`
					Note     string `json:"note"`
				} `json:"task"`
			} `json:"enrolled"`
		} `json:"fleet"`
	}
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatal(err)
	}
	for _, e := range view.Fleet.Enrolled {
		if e.ID == agentID && e.Task != nil {
			return e.Task.Status, e.Task.ReportID, e.Task.Note
		}
	}
	t.Fatalf("no task visible for %s", agentID)
	return "", "", ""
}

// visibleCVEs returns the CVEs the findings view shows for this endpoint.
func visibleCVEs(t *testing.T, ts *httptest.Server, host string) []string {
	t.Helper()
	_, body := dashDo(t, ts.URL, http.MethodGet, "/api/vulnerabilities?q="+host, "")
	var list struct {
		Items []struct {
			CVE string `json:"cve"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, it := range list.Items {
		out = append(out, it.CVE)
	}
	return out
}

func syntheticReport(id string, complete *bool, reasons []string) model.Report {
	return model.Report{
		ReportID: id,
		Metadata: model.ScanMetadata{Host: "e2e-endpoint", Complete: complete, IncompleteReasons: reasons},
		Findings: []model.Finding{{
			FindingID: "F-E2E-1", Asset: "e2e-endpoint", Ecosystem: "Ubuntu", Product: "openssl",
			InstalledVersion: "3.0.1", VulnerabilityID: "CVE-2026-0042", Severity: "high", FixedVersion: "3.0.13",
		}},
	}
}

// TestWatcherTaskSucceedsOnlyWithAStoredCompleteReport drives the real task
// handler (runTask) against a live server: a complete scan succeeds and its
// finding is visible to the operator; an incomplete scan is uploaded as partial
// evidence, fails with its reasons, and is still visible as such.
func TestWatcherTaskSucceedsOnlyWithAStoredCompleteReport(t *testing.T) {
	ts, cfg, configPath := endpointHarness(t)
	prevScan, prevReady := scanRun, datasetReady
	t.Cleanup(func() { scanRun, datasetReady = prevScan, prevReady })
	datasetReady = func() bool { return true }

	// Complete scan: the endpoint reports, then succeeds.
	complete := true
	task := queueAndClaim(t, ts, cfg)
	scanRun = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		return scan.Result{Report: syntheticReport("SCAN-E2E-COMPLETE", &complete, nil)}, nil
	}
	runTask(context.Background(), cfg, task, configPath)
	status, reportID, note := readTask(t, ts, cfg.AgentID)
	if status != "done" || reportID != "SCAN-E2E-COMPLETE" {
		t.Fatalf("complete scan: status=%q report=%q note=%q, want done with its report", status, reportID, note)
	}
	if cves := visibleCVEs(t, ts, "e2e-endpoint"); !contains(cves, "CVE-2026-0042") {
		t.Fatalf("the finding of a complete scan is not visible: %v", cves)
	}

	// Incomplete scan: the partial report is kept, but the task must not succeed.
	incomplete := false
	reasons := []string{"the Windows Update Agent did not run, so missing security updates were not assessed"}
	task = queueAndClaim(t, ts, cfg)
	scanRun = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		return scan.Result{Report: syntheticReport("SCAN-E2E-PARTIAL", &incomplete, reasons)}, nil
	}
	runTask(context.Background(), cfg, task, configPath)
	status, _, note = readTask(t, ts, cfg.AgentID)
	if status != "failed" || !strings.Contains(note, "Windows Update Agent did not run") {
		t.Fatalf("incomplete scan: status=%q note=%q, want failed with its reason", status, note)
	}
	if cves := visibleCVEs(t, ts, "e2e-endpoint"); !contains(cves, "CVE-2026-0042") {
		t.Fatalf("partial evidence must stay visible: %v", cves)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
