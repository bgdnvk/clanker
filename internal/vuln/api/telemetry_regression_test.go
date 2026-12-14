package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func saveTelemetryRun(t *testing.T, s *Server, host, id string, at time.Time, complete *bool, findings ...model.Finding) {
	t.Helper()
	var rep model.Report
	rep.ReportID = id
	rep.Metadata.Host = host
	rep.Metadata.Complete = complete
	rep.Metadata.FinishedAt = &at
	rep.Inventory.Asset.Hostname = host
	rep.Inventory.Packages = []model.Package{{Name: "sample-" + host, Version: "1.0"}}
	rep.Findings = findings
	if complete != nil && !*complete {
		rep.Metadata.IncompleteReasons = []string{"collection failed"}
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	rr := model.RunRecord{Host: host, ID: id, Mode: "agent", StartedAt: at, FinishedAt: at, Complete: complete,
		IncompleteReasons: rep.Metadata.IncompleteReasons, FindingIDs: report.FindingFingerprints(findings), FindingCount: len(findings)}
	if err := s.store.SaveRun(t.Context(), rr, b); err != nil {
		t.Fatal(err)
	}
}

func TestOverviewDistinguishesUnknownIncompleteAndClean(t *testing.T) {
	s := fleetServer(t)
	now := s.opts.Now()
	yes, no := true, false
	positive := model.Finding{FindingID: "old", VulnerabilityID: "CVE-2026-0001", Product: "old", InstalledVersion: "1.0"}
	other := model.Finding{FindingID: "new", VulnerabilityID: "CVE-2026-0002", Product: "new", InstalledVersion: "1.0"}
	saveTelemetryRun(t, s, "partial", "RUN-A", now.Add(-time.Hour), &yes, positive)
	saveTelemetryRun(t, s, "legacy", "RUN-B", now.Add(-time.Minute), nil)
	saveTelemetryRun(t, s, "clear", "RUN-C", now.Add(-time.Second), &yes)
	saveTelemetryRun(t, s, "partial", "RUN-D", now, &no, other)
	var o overviewResponse
	if r := dashGet(t, s.Handler(), "/api/overview", &o); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if o.Coverage.Assessed != 1 || o.Coverage.Incomplete != 2 || len(o.Activity) < 3 || o.Activity[0].Kind != "agent" || o.Activity[0].Status != "incomplete" || o.Activity[0].Error != "collection failed" || o.Activity[2].Status != "unknown" {
		t.Fatalf("overview: %+v %+v", o.Coverage, o.Activity)
	}
	ds, err := s.buildDataset(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h := ds.Hosts["partial"]
	if len(h.Findings) != 2 || h.Findings[0].Unverified || !h.Findings[1].Unverified || h.Findings[1].ReportID != "RUN-A" {
		t.Fatalf("lost or misattributed evidence: %+v", h.Findings)
	}
	saveTelemetryRun(t, s, "partial", "RUN-E", now.Add(time.Second), &yes)
	ds, err = s.buildDataset(t.Context())
	if err != nil || len(ds.Hosts["partial"].Findings) != 0 {
		t.Fatalf("old observations persisted past a complete assessment: %v", err)
	}
}

func TestQuietHostSurvivesFleetHistoryLimits(t *testing.T) {
	s := fleetServer(t)
	now := s.opts.Now()
	yes := true
	saveTelemetryRun(t, s, "quiet", "RUN-Q", now.Add(-time.Hour), &yes)
	for i := 0; i < 501; i++ {
		saveTelemetryRun(t, s, "busy", fmt.Sprintf("RUN-%04d", i), now.Add(time.Duration(i-501)*time.Second), &yes)
	}
	ds, err := s.buildDataset(t.Context())
	if err != nil || ds.Hosts["quiet"] == nil || len(ds.Hosts) != 2 || len(ds.Runs) != 200 {
		t.Fatalf("missing quiet host: %v", err)
	}
	r := request(t, s.Handler(), "GET", "/api/software/export?host=quiet", "", dash())
	if r.Code != 200 || !strings.Contains(r.Body.String(), "sample-quiet") {
		t.Fatalf("inventory missing: %d %s", r.Code, r.Body.String())
	}
}
