package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestRequestIDsAreEchoedOrGeneratedAndLogged(t *testing.T) {
	var logs bytes.Buffer
	srv, err := New(Options{
		DisableBackgroundJobs: true,
		CachePath:             t.TempDir() + "/intel.db",
		Logger:                slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	rec := request(t, h, "GET", "/api/health", "", map[string]string{"X-Request-ID": "client-req-123"})
	if rec.Header().Get("X-Request-ID") != "client-req-123" {
		t.Fatalf("valid request id was not echoed: %q", rec.Header().Get("X-Request-ID"))
	}
	generated := request(t, h, "GET", "/api/health", "", map[string]string{"X-Request-ID": "bad id with spaces!"})
	if id := generated.Header().Get("X-Request-ID"); id == "" || id == "bad id with spaces!" {
		t.Fatalf("invalid request id was not replaced: %q", id)
	}
	// Logs carry the same request id and terminal status/duration.
	if !strings.Contains(logs.String(), "request_id=client-req-123") || !strings.Contains(logs.String(), "status=200") ||
		!strings.Contains(logs.String(), "duration_ms=") {
		t.Fatalf("request log lacks correlation fields:\n%s", logs.String())
	}
}

func TestOperationalMetricsAreAdminOnlyBoundedAndScrapeable(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	if _, err := srv.auth.AddUser("victor", "viewer-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	admin := signIn(t, h, "admin", testPassword)
	viewer := signIn(t, h, "victor", "viewer-long-password")

	if code := withCookie(t, h, "GET", "/api/operations/metrics", "", viewer); code != http.StatusForbidden {
		t.Fatalf("viewer metrics = %d, want 403", code)
	}
	rec := request(t, h, "GET", "/api/operations/metrics", "", map[string]string{"Cookie": admin.Name + "=" + admin.Value})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin metrics = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics content type = %q", rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{
		"clanker_guard_up 1",
		"clanker_guard_uptime_seconds ",
		"clanker_guard_http_requests_total{",
		"clanker_guard_http_request_duration_seconds_bucket{",
		"clanker_guard_agents{",
		"clanker_guard_scan_jobs{",
		"clanker_guard_runs_total ",
		"clanker_guard_derivations{",
		"clanker_guard_db_size_bytes ",
		"clanker_guard_intel_records{",
		"clanker_guard_intel_snapshot",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q:\n%s", want, body)
		}
	}
	// Bounded-cardinality guard: no host names, usernames, IPs or raw paths in metric labels.
	for _, forbidden := range []string{"localhost", "127.0.0.1", "/api/operations/metrics"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics leaked disallowed label/value %q", forbidden)
		}
	}
	if strings.Contains(body, "host=") || strings.Contains(body, "path=") || strings.Contains(body, "user=") {
		t.Errorf("metrics must not carry per-request/host labels:\n%s", body)
	}
}

func TestAuditExportJSONLHasVerifiableSignature(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	admin := signIn(t, h, "admin", testPassword)
	if code := withCookie(t, h, "POST", "/api/agents/enroll-token", `{"label":"audit"}`, admin); code != 200 {
		t.Fatalf("audit action seed = %d", code)
	}
	rec := request(t, h, "GET", "/api/audit/export?format=jsonl", "", map[string]string{"Cookie": admin.Name + "=" + admin.Value})
	if rec.Code != http.StatusOK {
		t.Fatalf("jsonl export = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "ndjson") {
		t.Fatalf("content type = %q", ct)
	}
	sig := rec.Header().Get("X-Guard-Audit-Signature")
	if !strings.HasPrefix(sig, "hmac-sha256:") {
		t.Fatalf("signature header = %q", sig)
	}
	mac, err := srv.secrets.MAC("audit-export", rec.Body.Bytes())
	if err != nil || sig != "hmac-sha256:"+mac {
		t.Fatalf("jsonl signature mismatch: header=%q computed=%q err=%v", sig, mac, err)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) == 0 {
		t.Fatal("export produced no lines")
	}
	var entry struct {
		Action string `json:"action"`
		Hash   string `json:"hash"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil || entry.Action != "agent.enroll_token_minted" || entry.Hash == "" {
		t.Fatalf("jsonl last entry = %+v err=%v", entry, err)
	}
}
