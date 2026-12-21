package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAccountProfileReadUpdateAndValidation(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	if _, err := srv.auth.AddUserProfile("dana", "another-long-password", "operator", "Dana Scully", "dana@example.com", "Security"); err != nil {
		t.Fatal(err)
	}
	cookie := signIn(t, h, "dana", "another-long-password")
	headers := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}

	var acct accountView
	rec := request(t, h, "GET", "/api/account", "", headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/account = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Principal != "password" || acct.Username != "dana" || acct.FullName != "Dana Scully" ||
		acct.DisplayName != "Dana Scully" || acct.Email != "dana@example.com" ||
		acct.Organization != "Security" || acct.Role != "operator" ||
		acct.Application != "Clanker Guard" || !acct.Permissions["write"] || acct.Permissions["admin"] ||
		!acct.CanEditProfile || !acct.CanChangePassword {
		t.Fatalf("account = %+v", acct)
	}

	// An operator (non-admin) can edit their own profile and the change is
	// visible to the session probe used by the header.
	updated := request(t, h, "PATCH", "/api/account",
		`{"full_name":"Dr. Dana Scully","email":"dana.scully@example.com","organization":"X-Files"}`,
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value, "Origin": "http://example.com"})
	if updated.Code != http.StatusOK {
		t.Fatalf("PATCH /api/account = %d: %s", updated.Code, updated.Body.String())
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &acct); err != nil {
		t.Fatal(err)
	}
	if acct.FullName != "Dr. Dana Scully" || acct.Email != "dana.scully@example.com" || acct.Organization != "X-Files" {
		t.Fatalf("updated account = %+v", acct)
	}
	var sess authSessionResponse
	rec = request(t, h, "GET", "/api/auth/session", "", headers)
	if err := json.Unmarshal(rec.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	if sess.FullName != "Dr. Dana Scully" || sess.Email != "dana.scully@example.com" || sess.Organization != "X-Files" {
		t.Fatalf("session profile = %+v", sess)
	}

	// Malformed email is rejected and does not mutate the stored profile.
	bad := request(t, h, "PATCH", "/api/account", `{"email":"not-an-email"}`,
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value, "Origin": "http://example.com"})
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "valid email") {
		t.Fatalf("invalid email = %d: %s", bad.Code, bad.Body.String())
	}
	got, _ := srv.auth.PublicUserFor("dana")
	if got.Email != "dana.scully@example.com" {
		t.Fatalf("invalid update changed stored profile: %+v", got)
	}

	// A viewer may also edit their own profile (own-account permission is not admin).
	if _, err := srv.auth.AddUserProfile("victor", "another-long-password", "viewer", "", "", ""); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, h, "victor", "another-long-password")
	if code := withCookie(t, h, "PATCH", "/api/account", `{"full_name":"Victor Viewer"}`, viewer); code != http.StatusOK {
		t.Fatalf("viewer profile update = %d, want 200", code)
	}
	if code := withCookie(t, h, "PUT", "/api/settings", `{"policy":{"fail_on":"high"}}`, viewer); code != http.StatusForbidden {
		t.Fatalf("viewer settings = %d, want 403", code)
	}
}

func TestAccountPasswordChangeRotatesSessionsAndRequiresCurrentPassword(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	if _, err := srv.auth.AddUserProfile("dana", "another-long-password", "operator", "Dana", "dana@example.com", ""); err != nil {
		t.Fatal(err)
	}
	cookie := signIn(t, h, "dana", "another-long-password")
	other := signIn(t, h, "dana", "another-long-password")
	headers := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value, "Origin": "http://example.com"}

	if rec := request(t, h, "POST", "/api/account/password",
		`{"current_password":"wrong-password","new_password":"a-new-long-password"}`, headers); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong current password = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, h, "POST", "/api/account/password",
		`{"current_password":"another-long-password","new_password":"short"}`, headers); rec.Code != http.StatusBadRequest {
		t.Fatalf("short new password = %d", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/account/password",
		`{"current_password":"another-long-password","new_password":"another-long-password"}`, headers); rec.Code != http.StatusBadRequest {
		t.Fatalf("unchanged password = %d", rec.Code)
	}
	rec := request(t, h, "POST", "/api/account/password",
		`{"current_password":"another-long-password","new_password":"a-new-long-password"}`, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change = %d: %s", rec.Code, rec.Body.String())
	}
	rotated := sessionCookie(t, rec)
	if rotated.Value == "" || rotated.Value == cookie.Value {
		t.Fatal("password change must issue a fresh session cookie")
	}
	// Current browser stays signed in with the new cookie; the old cookie and
	// the other browser are invalidated.
	if code := request(t, h, "GET", "/api/account", "", map[string]string{"Cookie": rotated.Name + "=" + rotated.Value}).Code; code != http.StatusOK {
		t.Fatalf("new session after password change = %d", code)
	}
	if code := request(t, h, "GET", "/api/account", "", map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}).Code; code != http.StatusUnauthorized {
		t.Fatalf("old session after password change = %d, want 401", code)
	}
	if code := request(t, h, "GET", "/api/account", "", map[string]string{"Cookie": other.Name + "=" + other.Value}).Code; code != http.StatusUnauthorized {
		t.Fatalf("other session after password change = %d, want 401", code)
	}
	if rec := login(t, h, "dana", "a-new-long-password"); rec.Code != http.StatusOK {
		t.Fatalf("login with new password = %d", rec.Code)
	}
	if rec := login(t, h, "dana", "another-long-password"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("login with old password = %d, want 401", rec.Code)
	}
}

func TestAccountRevokeOtherSessionsKeepsCurrent(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	if _, err := srv.auth.AddUser("dana", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	first := signIn(t, h, "dana", "another-long-password")
	second := signIn(t, h, "dana", "another-long-password")
	rec := request(t, h, "POST", "/api/account/sessions/revoke-others", "",
		map[string]string{"Cookie": first.Name + "=" + first.Value, "Origin": "http://example.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke-others = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Revoked int  `json:"revoked"`
		Kept    bool `json:"current_kept"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Revoked != 1 || !body.Kept {
		t.Fatalf("response = %+v", body)
	}
	if code := request(t, h, "GET", "/api/account", "", map[string]string{"Cookie": first.Name + "=" + first.Value}).Code; code != http.StatusOK {
		t.Fatalf("current session = %d, want 200", code)
	}
	if code := request(t, h, "GET", "/api/account", "", map[string]string{"Cookie": second.Name + "=" + second.Value}).Code; code != http.StatusUnauthorized {
		t.Fatalf("other session = %d, want 401", code)
	}
}

func TestTokenPrincipalAccountIsReadOnly(t *testing.T) {
	srv, err := New(Options{DisableBackgroundJobs: true,
		CachePath: t.TempDir() + "/intel.db",
		Token:     "s3cret-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()
	headers := map[string]string{"X-Guard-Token": "s3cret-token"}
	rec := request(t, h, "GET", "/api/account", "", headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/account token = %d: %s", rec.Code, rec.Body.String())
	}
	var acct accountView
	if err := json.Unmarshal(rec.Body.Bytes(), &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Principal != "token" || !acct.Authenticated || acct.Role != "admin" ||
		acct.DisplayName != "API Token" || acct.CanEditProfile || acct.CanChangePassword || !acct.Permissions["admin"] {
		t.Fatalf("token account = %+v", acct)
	}
	// Token mode session advertises the same identity to the header.
	var sess authSessionResponse
	rec = request(t, h, "GET", "/api/auth/session", "", headers)
	if err := json.Unmarshal(rec.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	if sess.Username != "api-token" || sess.FullName != "API Token" || sess.Role != "admin" || sess.Principal != "token" {
		t.Fatalf("token session = %+v", sess)
	}
	if rec := request(t, h, "PATCH", "/api/account", `{"full_name":"Someone"}`, headers); rec.Code != http.StatusBadRequest {
		t.Fatalf("token profile update = %d, want 400", rec.Code)
	}
	if rec := request(t, h, "POST", "/api/account/password", `{}`, headers); rec.Code != http.StatusBadRequest {
		t.Fatalf("token password change = %d, want 400", rec.Code)
	}
}

func TestUserCreateAcceptsProfileFields(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	admin := signIn(t, h, "admin", testPassword)
	body := `{"username":"sam","password":"another-long-password","role":"operator","full_name":"Sam Carter","email":"sam@example.com","organization":"SGC"}`
	if code := withCookie(t, h, "POST", "/api/users", body, admin); code != http.StatusOK {
		t.Fatalf("create user with profile = %d", code)
	}
	u, err := srv.auth.PublicUserFor("sam")
	if err != nil {
		t.Fatal(err)
	}
	if u.FullName != "Sam Carter" || u.Email != "sam@example.com" || u.Organization != "SGC" {
		t.Fatalf("created profile = %+v", u)
	}
}
