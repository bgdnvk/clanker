package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

func TestAuditCoversLoginFailuresAIEnrollmentAndAutomation(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")
	st, err := auth.Write(authPath, "admin", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		CachePath: filepath.Join(dir, "intel.db"), ToolVersion: "audit-test",
		Token:    "dash-token",
		AuthPath: authPath, Auth: st, DisableBackgroundJobs: true,
		GitLabPath: filepath.Join(dir, "gitlab.json"), GitHubPath: filepath.Join(dir, "github.json"),
		Getenv: func(string) string { return "" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()
	// Failed login and a failed rate-limit sequence are audited without password.
	badLogin := `{"username":"admin","password":"wrong-password"}`
	for i := 0; i < 2; i++ {
		rec := request(t, h, "POST", "/api/auth/login", badLogin, map[string]string{"Origin": "http://example.com"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad login = %d", rec.Code)
		}
	}
	// Mint an enrollment token and enroll an agent (audited).
	rec := request(t, h, "POST", "/api/agents/enroll-token", `{"label":"audit-laptop"}`, dash())
	if rec.Code != 200 {
		t.Fatalf("mint = %d: %s", rec.Code, rec.Body.String())
	}
	var minted struct {
		Token string `json:"enroll_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if rec := request(t, h, "POST", "/api/agents/enroll", `{"host":"audit-host"}`, map[string]string{"X-Guard-Enroll-Token": minted.Token}); rec.Code != 200 {
		t.Fatalf("enroll = %d: %s", rec.Code, rec.Body.String())
	}
	// AI settings/credential and automation config changes are audited.
	if rec := request(t, h, "PUT", "/api/settings/ai", `{"provider":"deepseek","model":"deepseek-chat"}`, dash()); rec.Code != 200 {
		t.Fatalf("ai settings = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "PUT", "/api/settings/ai/credential", `{"provider":"deepseek","api_key":"sk-audit-secret"}`, dash()); rec.Code != 200 {
		t.Fatalf("ai credential = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "PUT", "/api/settings/automation", `{"mode":"manual","min_severity":"high","max_per_run":5}`, dash()); rec.Code != 200 {
		t.Fatalf("automation put = %d: %s", rec.Code, rec.Body.String())
	}

	entries, err := srv.store.ListAudit(context.Background(), 200, "", "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range entries {
		got[e.Action]++
		if strings.Contains(e.Detail, "sk-audit-secret") || strings.Contains(e.Detail, "wrong-password") {
			t.Fatalf("secret/password leaked into audit detail: %+v", e)
		}
	}
	for _, action := range []string{
		"auth.login_failed", "agent.enroll_token_minted", "agent.enroll",
		"ai.settings", "ai.credential_set", "automation.config",
	} {
		if got[action] == 0 {
			t.Fatalf("missing audit action %q; got %v", action, got)
		}
	}
	// Export is signed, hash-chained, and verifies.
	if err := srv.store.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	exp := request(t, h, "GET", "/api/audit/export", "", dash())
	if exp.Code != 200 {
		t.Fatalf("export = %d: %s", exp.Code, exp.Body.String())
	}
	var exported struct {
		Entries   []intel.AuditEntry `json:"entries"`
		HeadHash  string             `json:"head_hash"`
		Signature string             `json:"signature"`
	}
	if err := json.Unmarshal(exp.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Entries) == 0 || exported.HeadHash == "" || !strings.HasPrefix(exported.Signature, "hmac-sha256:") {
		t.Fatalf("export shape = %+v", exported)
	}
	payload, _ := json.Marshal(exported.Entries)
	mac, err := srv.secrets.MAC("audit-export", payload)
	if err != nil || exported.Signature != "hmac-sha256:"+mac {
		t.Fatalf("export signature mismatch: %q err=%v", exported.Signature, err)
	}
}

func TestViewerCannotReadAuditAndAuditIsTamperEvident(t *testing.T) {
	// Seed a password server with a viewer + admin for permission assertions.
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")
	st, err := auth.Write(authPath, "admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUser("viewer", "viewer-password-123", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	asrv, err := New(Options{CachePath: filepath.Join(dir, "intel.db"), ToolVersion: "audit-rbac",
		AuthPath: authPath, Auth: st, DisableBackgroundJobs: true, Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	defer asrv.Close()
	login := func(user, pass string) string {
		rec := request(t, asrv.Handler(), "POST", "/api/auth/login", `{"username":"`+user+`","password":"`+pass+`"}`, map[string]string{"Origin": "http://example.com"})
		if rec.Code != 200 {
			t.Fatalf("login %s = %d: %s", user, rec.Code, rec.Body.String())
		}
		for _, c := range rec.Result().Cookies() {
			if strings.Contains(c.Name, "session") || strings.Contains(c.Name, "guard") {
				return c.Name + "=" + c.Value
			}
		}
		t.Fatalf("no session cookie for %s", user)
		return ""
	}
	cookie := login("viewer", "viewer-password-123")
	for _, path := range []string{"/api/audit", "/api/audit/export"} {
		rec := request(t, asrv.Handler(), "GET", path, "", map[string]string{"Cookie": cookie})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s = %d, want 403", path, rec.Code)
		}
	}
	// Append-only triggers reject direct tampering.
	if err := asrv.store.AppendAudit(context.Background(), intel.AuditEntry{At: "2026-01-01T00:00:00Z", Actor: "a", Action: "one"}); err != nil {
		t.Fatal(err)
	}
	if _, err := asrv.store.DB().Exec(`UPDATE audit_log SET detail='tampered'`); err == nil {
		t.Fatal("audit UPDATE succeeded; append-only trigger missing")
	}
	if _, err := asrv.store.DB().Exec(`DELETE FROM audit_log`); err == nil {
		t.Fatal("audit DELETE succeeded; append-only trigger missing")
	}
	// Bypassing the trigger to alter history is detected by chain verification.
	if _, err := asrv.store.DB().Exec(`DROP TRIGGER audit_log_no_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := asrv.store.DB().Exec(`UPDATE audit_log SET detail='tampered'`); err != nil {
		t.Fatal(err)
	}
	if err := asrv.store.VerifyAuditChain(context.Background()); err == nil {
		t.Fatal("tampered audit chain verified successfully")
	} else if !strings.Contains(err.Error(), "audit chain broken") {
		t.Fatalf("unexpected chain error: %v", err)
	}
}

func TestLegacyAuditRowsAreChainedOnMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE audit_log (
		seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
		remote TEXT NOT NULL DEFAULT '');
		INSERT INTO audit_log (at, actor, action, detail) VALUES ('2026-01-01T00:00:00Z','old','legacy.action','before-chain');`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := intel.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("legacy chain did not migrate: %v", err)
	}
	if err := st.AppendAudit(context.Background(), intel.AuditEntry{At: "2026-01-02T00:00:00Z", Actor: "new", Action: "new.action"}); err != nil {
		t.Fatal(err)
	}
	if err := st.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("chain broken after append: %v", err)
	}
}
