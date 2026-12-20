package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/ticketing"
)

func TestPostWebhookBlocksPrivateAndMetadataByDefault(t *testing.T) {
	ctx := context.Background()
	cases := []string{
		"http://10.0.0.5/hook",
		"https://10.0.0.5/hook",
		"http://169.254.169.254/latest/meta-data",
		"https://169.254.169.254/latest/meta-data",
		"http://93.184.216.34/hook",
	}
	for _, raw := range cases {
		err := postWebhook(ctx, raw, []byte(`{}`), "")
		if err == nil {
			t.Fatalf("postWebhook(%q) succeeded, want refusal", raw)
		}
		if !strings.Contains(err.Error(), "refused") {
			t.Fatalf("postWebhook(%q) = %v, want refusal context", raw, err)
		}
	}
}

func TestEnrollmentTokenTTLIsCappedAndWarnsAboutHistory(t *testing.T) {
	srv := fleetServer(t)
	rec := request(t, srv.Handler(), "POST", "/api/agents/enroll-token", `{"label":"laptop","ttl_hours":720}`, dash())
	if rec.Code != 200 {
		t.Fatalf("mint = %d: %s", rec.Code, rec.Body.String())
	}
	var minted struct {
		ExpiresAt      string `json:"expires_at"`
		TTLCapped      bool   `json:"ttl_capped"`
		MaxTTLHours    int    `json:"max_ttl_hours"`
		HistoryWarning string `json:"history_warning"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if !minted.TTLCapped || minted.MaxTTLHours != 24 {
		t.Fatalf("ttl cap fields = %+v", minted)
	}
	expires, err := time.Parse(time.RFC3339, minted.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(expires) > 25*time.Hour {
		t.Fatalf("expires_at = %s, want within the 24h cap", expires)
	}
	if !strings.Contains(strings.ToLower(minted.HistoryWarning), "history") {
		t.Fatalf("history_warning = %q", minted.HistoryWarning)
	}
}

func TestTicketingCredentialFilePermissionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	gitlabPath := filepath.Join(dir, "gitlab.json")
	if err := os.WriteFile(gitlabPath, []byte(`{"enabled":true,"url":"https://gitlab.example","token":"glpat-x","project_id":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ticketing.Load(gitlabPath); err != nil {
		t.Fatalf("0600 file rejected: %v", err)
	}
	if err := os.Chmod(gitlabPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ticketing.Load(gitlabPath); err == nil {
		t.Fatal("0644 gitlab credential file was accepted")
	}
	ghPath := filepath.Join(dir, "github.json")
	if err := os.WriteFile(ghPath, []byte(`{"enabled":true,"token":"ghp_x","repository":"a/b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ghPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ticketing.LoadGitHub(ghPath); err == nil {
		t.Fatal("0644 github credential file was accepted")
	}
}

func TestLegacyPlaintextSettingsSecretsAreEncryptedAndReopen(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "intel.db")
	store, err := intel.OpenStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.SetSetting(ctx, "nvd_api_key", "legacy-nvd-key"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.webhook_secret", "legacy-webhook-secret"); err != nil {
		t.Fatal(err)
	}
	store.Close()

	keyPath := filepath.Join(dir, "config", "secrets.key")
	opts := Options{CachePath: cache, SecretKeyPath: keyPath, ToolVersion: "test", DisableBackgroundJobs: true, Getenv: func(string) string { return "" }}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	check := func(s *Server) {
		t.Helper()
		for name, want := range map[string]string{
			"nvd_api_key":           "legacy-nvd-key",
			"notify.webhook_secret": "legacy-webhook-secret",
		} {
			raw, ok, err := s.store.Setting(ctx, name)
			if err != nil || !ok {
				t.Fatalf("%s missing: %v", name, err)
			}
			if raw == want || strings.Contains(raw, want) {
				t.Fatalf("%s still stored in plaintext: %q", name, raw)
			}
			if !strings.HasPrefix(raw, "enc:v1:") {
				t.Fatalf("%s not encrypted: %q", name, raw)
			}
			if got := s.revealSecret(name, raw); got != want {
				t.Fatalf("%s decrypt = %q, want %q", name, got, want)
			}
		}
	}
	check(srv)
	srv.Close()
	// Key file must be owner-only and not inside the data cache directory.
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secret key mode/err = %v %v", info, err)
	}
	// Restart with the same key path decrypts; a different key fails closed.
	srv2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	check(srv2)
	srv2.Close()
	opts.SecretKeyPath = filepath.Join(dir, "other-config", "secrets.key")
	srv3, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer srv3.Close()
	if got := srv3.revealSecret("nvd_api_key", mustSetting(t, srv3, "nvd_api_key")); got != "" {
		t.Fatalf("wrong key decrypted legacy secret: %q", got)
	}
}

func mustSetting(t *testing.T, s *Server, name string) string {
	t.Helper()
	v, _, err := s.store.Setting(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSettingsRejectsUnsafeWebhookTargets(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	for _, target := range []string{
		"http://hooks.example.com/clanker",
		"http://10.0.0.5/hook",
		"https://169.254.169.254/latest/meta-data",
		"file:///etc/passwd",
	} {
		rec := request(t, h, "PUT", "/api/settings", `{"operations":{"notify.webhook_url":"`+target+`"}}`, dash())
		if rec.Code != 400 {
			t.Fatalf("unsafe webhook %q accepted with %d: %s", target, rec.Code, rec.Body.String())
		}
	}
	// A loopback URL remains usable for local receivers.
	rec := doJSON(t, h, "PUT", "/api/settings", map[string]any{
		"operations": map[string]string{"notify.webhook_url": "http://127.0.0.1:9999/hook"},
	}, nil)
	if rec.Code != 200 {
		t.Fatalf("loopback webhook rejected: %d %s", rec.Code, rec.Body.String())
	}
}
