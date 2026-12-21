package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// TestAPIContractFieldsMatchWebClient reads the shared contract manifest and
// verifies every field the web client relies on exists in the live response.
func TestAPIContractFieldsMatchWebClient(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "web", "src", "lib", "contract-fields.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read contract manifest: %v", err)
	}
	var manifest struct {
		Endpoints []struct {
			Method string   `json:"method"`
			Path   string   `json:"path"`
			Fields []string `json:"fields"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse contract manifest: %v", err)
	}

	srv, _ := newTestServer(t)
	now := time.Now().UTC()
	rec, rawReport := syntheticReport("contract-host", "SCAN-CONTRACT", now,
		testFinding("CVE-2026-9001", false, "high", "confirmed_applicability", "ubuntu", "Ubuntu", 7.0, "2.0"))
	if err := srv.store.SaveRun(context.Background(), rec, rawReport); err != nil {
		t.Fatal(err)
	}
	var rep model.Report
	if err := json.Unmarshal(rawReport, &rep); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.deriveReport(context.Background(), rep, "scan"); err != nil {
		t.Fatal(err)
	}

	for _, ep := range manifest.Endpoints {
		if ep.Method != http.MethodGet {
			t.Fatalf("unsupported method in contract manifest: %s", ep.Method)
		}
		r := request(t, srv.Handler(), http.MethodGet, ep.Path, "", nil)
		if r.Code != http.StatusOK {
			t.Fatalf("%s = %d: %s", ep.Path, r.Code, r.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s response is not an object: %v", ep.Path, err)
		}
		for _, field := range ep.Fields {
			if _, ok := body[field]; !ok {
				t.Fatalf("%s is missing field %q listed in web contract", ep.Path, field)
			}
		}
		if ep.Path == "/api/assets/contract-host" {
			if _, ok := body["coverage_notices"].([]any); !ok {
				t.Fatalf("coverage_notices must be an array, got %T", body["coverage_notices"])
			}
		}
		if ep.Path == "/api/agents" {
			note, _ := body["managed_note"].(string)
			if !strings.Contains(note, "cannot execute arbitrary commands") {
				t.Fatalf("managed_note does not accurately describe endpoint task polling: %q", note)
			}
			eps, _ := body["endpoints"].([]any)
			if len(eps) == 0 {
				t.Fatal("expected at least one endpoint in contract test")
			}
			first, _ := eps[0].(map[string]any)
			if _, ok := first["agent_version"]; !ok {
				t.Fatalf("endpoints item missing agent_version: %+v", first)
			}
		}
	}
}
