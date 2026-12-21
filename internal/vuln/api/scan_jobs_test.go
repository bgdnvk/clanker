package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func scanJobsFromAPI(t *testing.T, srv *Server) []intel.Job {
	t.Helper()
	var body struct {
		Jobs   []intel.Job `json:"jobs"`
		Active int         `json:"active"`
	}
	rec := dashGet(t, srv.Handler(), "/api/scans", &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/scans = %d: %s", rec.Code, rec.Body.String())
	}
	return body.Jobs
}

func findJob(jobs []intel.Job, id string) *intel.Job {
	for i := range jobs {
		if jobs[i].ID == id {
			return &jobs[i]
		}
	}
	return nil
}

func TestEndpointScanCreatesAndCompletesScanJob(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "job-host")

	// Queueing is still a request, not a running scan job yet.
	q := request(t, h, "POST", "/api/agents/"+agentID+"/scan", "", dash())
	if q.Code != http.StatusAccepted && q.Code != http.StatusOK {
		t.Fatalf("queue = %d: %s", q.Code, q.Body.String())
	}
	if jobs := scanJobsFromAPI(t, srv); len(jobs) != 0 {
		t.Fatalf("queued request created a scan job before an agent claimed it: %+v", jobs)
	}
	c := request(t, h, "POST", "/api/agents/tasks/claim", "", agentHeaders(token))
	if c.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", c.Code, c.Body.String())
	}
	var claimed struct {
		Task struct {
			ID      string `json:"id"`
			Attempt int    `json:"attempts"`
		} `json:"task"`
	}
	if err := json.Unmarshal(c.Body.Bytes(), &claimed); err != nil || claimed.Task.ID == "" {
		t.Fatalf("claim body: %v %s", err, c.Body.String())
	}
	taskID := claimed.Task.ID
	job := findJob(scanJobsFromAPI(t, srv), taskID)
	if job == nil || job.Kind != "endpoint" || job.Status != intel.JobRunning || job.Host != "job-host" {
		t.Fatalf("claimed scan job = %+v", job)
	}

	// Check-in progress is reflected in the job row.
	checkin := `{"state":"scanning","phase":"inventory","percent":37,"message":"collecting packages","task_id":"` + taskID + `","attempt":1}`
	if rec := request(t, h, "POST", "/api/agents/checkin", checkin, agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("checkin = %d: %s", rec.Code, rec.Body.String())
	}
	job = findJob(scanJobsFromAPI(t, srv), taskID)
	if job == nil || job.Status != intel.JobRunning || job.Stage != "inventory" || job.Percent != 37 {
		t.Fatalf("running scan job = %+v", job)
	}

	headers := agentHeaders(token)
	headers["X-Guard-Task"] = taskID
	headers["X-Guard-Attempt"] = "1"
	headers["X-Guard-Sequence"] = "1"
	reportID := "SCAN-JOB-COMPLETE"
	if rec := request(t, h, "POST", "/api/agents/report", string(reportWithCompleteness(t, "job-host", reportID, true)), headers); rec.Code != http.StatusOK {
		t.Fatalf("report = %d: %s", rec.Code, rec.Body.String())
	}
	job = findJob(scanJobsFromAPI(t, srv), taskID)
	if job == nil || job.Status != intel.JobDone || job.ReportID != reportID || job.Error != "" {
		t.Fatalf("completed scan job = %+v", job)
	}
	var detail struct {
		Job    *intel.Job `json:"job"`
		Report bool       `json:"report_available"`
	}
	dashGet(t, h, "/api/scans/"+taskID, &detail)
	if detail.Job == nil || detail.Job.Status != intel.JobDone || !detail.Report {
		t.Fatalf("scan detail = %+v", detail)
	}
}

func TestStandaloneAgentReportCreatesCompletedScanJob(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	_, token := enrollAgent(t, srv, "standalone-host")
	reportID := "SCAN-STANDALONE"
	if rec := request(t, h, "POST", "/api/agents/report", string(reportWithCompleteness(t, "standalone-host", reportID, true)), agentHeaders(token)); rec.Code != http.StatusOK {
		t.Fatalf("standalone report = %d: %s", rec.Code, rec.Body.String())
	}
	job := findJob(scanJobsFromAPI(t, srv), reportID)
	if job == nil || job.Kind != "endpoint" || job.Status != intel.JobDone || job.Host != "standalone-host" || job.ReportID != reportID {
		t.Fatalf("standalone scan job = %+v", job)
	}
}

func TestFailedEndpointTaskCreatesFailedScanJob(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "failed-host")
	taskID := queueClaimedScan(t, srv, agentID, token)
	if rec := request(t, h, "POST", "/api/agents/tasks/complete",
		completeBody(taskID, "failed", ""), agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("complete failed = %d: %s", rec.Code, rec.Body.String())
	}
	job := findJob(scanJobsFromAPI(t, srv), taskID)
	if job == nil || job.Status != intel.JobFailed || job.Error == "" || job.Host != "failed-host" {
		t.Fatalf("failed scan job = %+v", job)
	}
}

func TestFeedSyncJobsAreNotListedAsScanJobs(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	old := time.Now().UTC().Add(-21 * 24 * time.Hour)
	finished := old.Add(time.Minute)
	if err := srv.store.CreateJob(t.Context(), intel.Job{
		ID: "SCAN-FEED-OLD", Kind: "feeds", Status: intel.JobDone,
		StartedAt: old, FinishedAt: &finished, Stage: "feeds", Percent: 100,
	}); err != nil {
		t.Fatal(err)
	}
	if jobs := scanJobsFromAPI(t, srv); len(jobs) != 0 {
		t.Fatalf("feed sync job was listed as a scan job: %+v", jobs)
	}
	// Feed job detail remains addressable for the feed update caller.
	var detail struct {
		Job *intel.Job `json:"job"`
	}
	dashGet(t, h, "/api/scans/SCAN-FEED-OLD", &detail)
	if detail.Job == nil || detail.Job.Kind != "feeds" {
		t.Fatalf("feed job detail = %+v", detail)
	}
}

func TestStartupBackfillsHistoricalRunsIntoScanJobs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intel.db")
	srv, err := New(Options{DisableBackgroundJobs: true, CachePath: path, ToolVersion: "0.1.0", Token: "dash-token"})
	if err != nil {
		t.Fatal(err)
	}
	complete := true
	now := time.Now().UTC()
	payload := reportWithCompleteness(t, "historic-host", "SCAN-HISTORIC", true)
	rec := model.RunRecord{
		ID: "SCAN-HISTORIC", Host: "historic-host", Mode: "agent",
		StartedAt: now.Add(-time.Minute), FinishedAt: now, Complete: &complete,
		FindingCount: 1,
	}
	if err := srv.store.SaveRun(t.Context(), rec, payload); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	// A restart sees the stored report and creates its missing job row.
	restarted, err := New(Options{DisableBackgroundJobs: true, CachePath: path, ToolVersion: "0.1.0", Token: "dash-token"})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	job := findJob(scanJobsFromAPI(t, restarted), "SCAN-HISTORIC")
	if job == nil || job.Kind != "endpoint" || job.Status != intel.JobDone ||
		job.Host != "historic-host" || job.ReportID != "SCAN-HISTORIC" {
		t.Fatalf("backfilled scan job = %+v", job)
	}
	// The backfill is idempotent across another restart.
	restarted.Close()
	again, err := New(Options{DisableBackgroundJobs: true, CachePath: path, ToolVersion: "0.1.0", Token: "dash-token"})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	var count int
	if err := again.store.DB().QueryRow(`SELECT count(*) FROM scan_jobs WHERE id = ? OR report_id = ?`,
		"SCAN-HISTORIC", "SCAN-HISTORIC").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("idempotent backfill created %d rows, want 1", count)
	}
}

func TestIncompleteEndpointReportJobIsFailedWithReportLink(t *testing.T) {
	srv := fleetServer(t)
	h := srv.Handler()
	agentID, token := enrollAgent(t, srv, "partial-host")
	taskID := queueClaimedScan(t, srv, agentID, token)
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = taskID
	headers["X-Guard-Attempt"] = "1"
	headers["X-Guard-Sequence"] = "1"
	reportID := "SCAN-PARTIAL-JOB"
	if rec := request(t, h, "POST", "/api/agents/report", string(reportWithCompleteness(t, "partial-host", reportID, false)), headers); rec.Code != http.StatusOK {
		t.Fatalf("partial report = %d: %s", rec.Code, rec.Body.String())
	}
	job := findJob(scanJobsFromAPI(t, srv), taskID)
	if job == nil || job.Status != intel.JobFailed || job.ReportID != reportID || !strings.Contains(job.Error, "coverage") {
		t.Fatalf("partial scan job = %+v", job)
	}
}
