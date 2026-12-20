package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

func TestOwnershipPutMergesOmittedFieldsAndPreservesAccess(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	// Seed a complete record, including access/service/mechanism/maintenance.
	full := `{
		"team":"Infrastructure","owner":"dana","service":"payments","environment":"production",
		"criticality":"high","exposure":"internal","contact":"oncall@example.com",
		"mechanism":"manual","maintenance_window":"Sun 02:00",
		"ssh_user":"deploy","ssh_port":2222,"ssh_host":"pay01.internal","ssh_jump":"bastion",
		"runbook_url":"https://wiki.example/pay"
	}`
	if rec := request(t, h, "PUT", "/api/ownership/pay01", full, dash()); rec.Code != http.StatusOK {
		t.Fatalf("seed ownership = %d: %s", rec.Code, rec.Body.String())
	}
	// A legacy/simple edit sends only the classification fields.
	rec := request(t, h, "PUT", "/api/ownership/pay01",
		`{"team":"Development","owner":"sam","exposure":"internet","environment":"staging","criticality":"critical","contact":"x@example.com"}`, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("partial put = %d: %s", rec.Code, rec.Body.String())
	}
	own, err := srv.remediate.Ownership("pay01")
	if err != nil {
		t.Fatal(err)
	}
	if own.Team != "Development" || own.Owner != "sam" {
		t.Fatalf("classification not updated: %+v", own)
	}
	if own.Service != "payments" || own.Mechanism != "manual" || own.MaintenanceWindow != "Sun 02:00" ||
		own.SSHUser != "deploy" || own.SSHPort != 2222 || own.SSHHost != "pay01.internal" ||
		own.SSHJump != "bastion" || own.RunbookURL != "https://wiki.example/pay" {
		t.Fatalf("partial ownership edit erased fields: %+v", own)
	}
	// Access-only edit preserves classification fields.
	rec = request(t, h, "PUT", "/api/ownership/pay01",
		`{"ssh_user":"ops","ssh_port":22,"ssh_host":"pay01.internal","ssh_jump":"","runbook_url":"https://wiki.example/v2"}`, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("access put = %d: %s", rec.Code, rec.Body.String())
	}
	own, _ = srv.remediate.Ownership("pay01")
	if own.Team != "Development" || own.Owner != "sam" || own.Environment != "staging" ||
		own.Criticality != "critical" || own.Contact != "x@example.com" {
		t.Fatalf("access edit erased classification: %+v", own)
	}
	if own.SSHUser != "ops" || own.SSHJump != "" || own.RunbookURL != "https://wiki.example/v2" {
		t.Fatalf("access edit not applied: %+v", own)
	}
}

func TestBulkOwnershipPreservesAccessAndServiceFields(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	seed := `{"team":"Infrastructure","service":"svc","environment":"production","criticality":"high","mechanism":"agent","maintenance_window":"Sun 02:00","ssh_user":"deploy","runbook_url":"https://wiki.example/x"}`
	if rec := request(t, h, "PUT", "/api/ownership/pay01", seed, dash()); rec.Code != 200 {
		t.Fatalf("seed = %d", rec.Code)
	}
	rec := request(t, h, "POST", "/api/ownership/bulk", `{"assets":["pay01"],"team":"Development","owner":"sam"}`, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk = %d: %s", rec.Code, rec.Body.String())
	}
	own, _ := srv.remediate.Ownership("pay01")
	if own.Team != "Development" || own.Owner != "sam" {
		t.Fatalf("bulk fields: %+v", own)
	}
	if own.Service != "svc" || own.Mechanism != "agent" || own.MaintenanceWindow != "Sun 02:00" ||
		own.SSHUser != "deploy" || own.RunbookURL != "https://wiki.example/x" || own.Environment != "production" {
		t.Fatalf("bulk erased fields: %+v", own)
	}
}

func TestSettingsValidationIsAtomicAndSecretNeedsExplicitClear(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	ctx := context.Background()

	// Seed policy + secret.
	if rec := doJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"policy": map[string]any{"fail_on": "critical", "fail_on_kev": true},
		"operations": map[string]string{
			"notify.webhook_secret": "top-secret",
			"notify.digest_hours":   "12",
		},
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("seed settings = %d: %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	doJSON(t, h, http.MethodGet, "/api/settings", nil, &got)
	if got["webhook_secret_set"] != true {
		t.Fatalf("webhook_secret_set = %v, want true", got["webhook_secret_set"])
	}
	if ops := got["operations"].(map[string]any); ops["notify.webhook_secret"] != nil {
		t.Fatalf("GET settings leaked webhook secret: %+v", ops)
	}

	// Invalid release_base must not partially write policy changes.
	rec := doJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"policy":       map[string]any{"fail_on": "low", "fail_on_kev": false},
		"release_base": "not-a-url",
		"operations":   map[string]string{"notify.webhook_secret": "new-secret"},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings = %d, want 400", rec.Code)
	}
	if v, _, _ := srv.store.Setting(ctx, "policy.fail_on"); v != "critical" {
		t.Fatalf("partial policy write happened: %q", v)
	}
	if v, _, _ := srv.store.Setting(ctx, "notify.webhook_secret"); srv.revealSecret("notify.webhook_secret", v) != "top-secret" || v == "top-secret" {
		t.Fatalf("partial secret write happened or secret stored in plaintext: %q", v)
	}

	// Saving operations with a blank secret keeps the stored secret and policy.
	if rec := doJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"operations": map[string]string{
			"notify.webhook_secret": "",
			"notify.digest_hours":   "24",
		},
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("blank secret save = %d: %s", rec.Code, rec.Body.String())
	}
	if v, _, _ := srv.store.Setting(ctx, "notify.webhook_secret"); srv.revealSecret("notify.webhook_secret", v) != "top-secret" {
		t.Fatalf("blank secret wiped stored secret: %q", v)
	}
	if v, _, _ := srv.store.Setting(ctx, "policy.fail_on"); v != "critical" {
		t.Fatalf("operations-only save reset policy: %q", v)
	}
	// Explicit clear removes it.
	if rec := doJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"operations":           map[string]string{"notify.webhook_secret": ""},
		"clear_webhook_secret": true,
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("clear secret = %d: %s", rec.Code, rec.Body.String())
	}
	if v, _, _ := srv.store.Setting(ctx, "notify.webhook_secret"); v != "" {
		t.Fatalf("explicit clear did not remove secret: %q", v)
	}
	// Clear flag applies even without the operations map.
	if rec := doJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"operations": map[string]string{"notify.webhook_secret": "second-secret"},
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("set secret again = %d", rec.Code)
	}
	if rec := doJSON(t, h, http.MethodPut, "/api/settings", map[string]any{
		"clear_webhook_secret": true,
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("clear alone = %d: %s", rec.Code, rec.Body.String())
	}
	if v, _, _ := srv.store.Setting(ctx, "notify.webhook_secret"); v != "" {
		t.Fatalf("clear flag did not remove secret: %q", v)
	}
	_ = remediate.Ownership{}
}
