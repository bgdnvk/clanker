package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfilePersistsValidatesAndSurvivesReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	st, err := Write(path, "admin", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.UpdateProfile("admin", "  Derek Zacharias  ", " derek_zacharias@hotmail.com ", " Secure Networks ")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if user.FullName != "Derek Zacharias" || user.Email != "derek_zacharias@hotmail.com" || user.Organization != "Secure Networks" {
		t.Fatalf("profile = %+v", user)
	}
	// Ensure the public view and the on-disk document both carry the fields.
	if got, err := st.PublicUserFor("ADMIN"); err != nil || got.FullName != user.FullName || got.Email != user.Email {
		t.Fatalf("PublicUserFor = %+v, %v", got, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc Credentials
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Users) != 1 || doc.Users[0].FullName != "Derek Zacharias" || doc.Users[0].Email != "derek_zacharias@hotmail.com" {
		t.Fatalf("persisted users = %+v", doc.Users)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reloaded.PublicUserFor("admin")
	if err != nil || got.Organization != "Secure Networks" {
		t.Fatalf("reloaded profile = %+v, %v", got, err)
	}
	for _, bad := range []struct {
		fullName, email, org string
	}{
		{"Name\nInjected", "", ""},
		{"", "not-an-email", ""},
		{"", "Derek <derek@example.com>", ""},
		{"", "", strings.Repeat("x", MaxOrganizationLength+1)},
		{strings.Repeat("x", MaxFullNameLength+1), "", ""},
	} {
		if _, err := reloaded.UpdateProfile("admin", bad.fullName, bad.email, bad.org); err == nil {
			t.Errorf("accepted invalid profile %+v", bad)
		}
	}
	// Invalid input leaves the stored profile untouched.
	got, _ = reloaded.PublicUserFor("admin")
	if got.FullName != "Derek Zacharias" || got.Email != "derek_zacharias@hotmail.com" {
		t.Fatalf("invalid update mutated profile: %+v", got)
	}
}

func TestAddUserProfileCarriesFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	st, err := Write(path, "admin", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.AddUserProfile("dana", "another-long-password", RoleOperator, "Dana Scully", "dana@example.com", "Security")
	if err != nil {
		t.Fatal(err)
	}
	if u.FullName != "Dana Scully" || u.Email != "dana@example.com" || u.Organization != "Security" {
		t.Fatalf("user = %+v", u)
	}
	if _, err := st.AddUserProfile("bad", "another-long-password", RoleViewer, "", "nope", ""); err == nil {
		t.Fatal("invalid email accepted on create")
	}
	if _, err := st.PublicUserFor("bad"); err == nil {
		t.Fatal("failed create left an account behind")
	}
}

func TestRevokeOtherSessionsKeepsCurrentSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	st, err := Write(path, "admin", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	first, _, err := st.SignSessionTTL("admin", now, time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := st.SignSessionTTL("admin", now.Add(time.Second), time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	third, _, err := st.SignSessionTTL("admin", now.Add(2*time.Second), time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	current, err := st.Session(first, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	n, err := st.RevokeOtherSessions("admin", current.SessionID, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("revoked = %d, want 2", n)
	}
	if _, err := st.Session(first, now.Add(4*time.Second)); err != nil {
		t.Fatalf("current session was revoked: %v", err)
	}
	for name, value := range map[string]string{"second": second, "third": third} {
		if _, err := st.Session(value, now.Add(4*time.Second)); err == nil {
			t.Fatalf("%s session should have been revoked", name)
		}
	}
}
