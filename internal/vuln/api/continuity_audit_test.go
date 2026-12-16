package api

// Data-continuity audit: the dashboard's numbers must reconcile with the
// findings list under equivalent filters. This test runs against a copy of
// the production database when present; otherwise it is skipped, so CI stays
// hermetic.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

const auditDB = "/tmp/audit-intel.db"

func auditServer(t *testing.T) *Server {
	t.Helper()
	if _, err := os.Stat(auditDB); err != nil {
		t.Skip("no production database copy at " + auditDB)
	}
	srv, err := New(Options{DisableBackgroundJobs: true, CachePath: auditDB, ToolVersion: "audit", Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

func TestDataContinuityOverviewMatchesFindings(t *testing.T) {
	srv := auditServer(t)

	var ov struct {
		Metrics struct {
			Total      int `json:"total"`
			Critical   int `json:"critical"`
			High       int `json:"high"`
			Medium     int `json:"medium"`
			Low        int `json:"low"`
			Actionable int `json:"actionable"`
			KEV        int `json:"kev"`
		} `json:"metrics"`
	}
	getJSON(t, srv, "/api/overview", &ov)

	var list struct {
		Total  int `json:"total"`
		Facets struct {
			Severity []countRow `json:"severity"`
			KEV      int        `json:"kev"`
		} `json:"facets"`
	}
	getJSON(t, srv, "/api/vulnerabilities?limit=100", &list)

	if ov.Metrics.Total != list.Total {
		t.Fatalf("overview total %d != findings total %d", ov.Metrics.Total, list.Total)
	}
	sevByName := map[string]int{}
	for _, s := range list.Facets.Severity {
		sevByName[s.Key] = s.Count
	}
	if ov.Metrics.Critical != sevByName["critical"] || ov.Metrics.High != sevByName["high"] ||
		ov.Metrics.Medium != sevByName["medium"] || ov.Metrics.Low != sevByName["low"] {
		t.Fatalf("severity split mismatch: overview %+v vs facets %v", ov.Metrics, sevByName)
	}
	if ov.Metrics.KEV != list.Facets.KEV {
		t.Fatalf("KEV count mismatch: overview %d vs facets %d", ov.Metrics.KEV, list.Facets.KEV)
	}
}

func TestDataContinuityAssetsMatchFilteredFindings(t *testing.T) {
	srv := auditServer(t)

	var assets struct {
		Items []struct {
			Host       string `json:"host"`
			Findings   int    `json:"findings"`
			Actionable int    `json:"actionable"`
			Critical   int    `json:"critical"`
			High       int    `json:"high"`
			KEV        int    `json:"kev"`
		} `json:"items"`
	}
	getJSON(t, srv, "/api/assets", &assets)

	for _, a := range assets.Items {
		var list struct {
			Total int `json:"total"`
		}
		getJSON(t, srv, "/api/vulnerabilities?asset="+a.Host+"&limit=100", &list)
		if list.Total != a.Findings {
			t.Fatalf("asset %s: row shows %d findings, filtered list shows %d", a.Host, a.Findings, list.Total)
		}
		// The asset detail must agree too.
		var detail struct {
			Findings json.RawMessage `json:"findings"`
		}
		getJSON(t, srv, "/api/assets/"+a.Host, &detail)
		var rows []json.RawMessage
		_ = json.Unmarshal(detail.Findings, &rows)
		if len(rows) != a.Findings {
			t.Fatalf("asset %s: detail shows %d findings, row shows %d", a.Host, len(rows), a.Findings)
		}
	}
}

func getJSON(t *testing.T, srv *Server, path string, out any) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}
