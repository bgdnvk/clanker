package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
)

// routePermissions is the complete route-by-route permission contract. The
// routeInventory test below checks that adding a route without adding it here
// fails, so a new admin configuration endpoint cannot silently inherit write.
var routePermissions = []struct {
	method, pattern string
	want            auth.Permission
}{
	{"GET", "/api/health", auth.PermRead},
	{"GET", "/api/ready", auth.PermRead},
	{"GET", "/api/auth/session", auth.PermRead},
	{"POST", "/api/auth/login", auth.PermWrite},
	{"POST", "/api/auth/logout", auth.PermWrite},
	{"GET", "/api/auth/sessions", auth.PermRead},
	{"POST", "/api/auth/logout-all", auth.PermRead},
	{"GET", "/api/account", auth.PermRead},
	{"PATCH", "/api/account", auth.PermRead},
	{"POST", "/api/account/password", auth.PermRead},
	{"POST", "/api/account/sessions/revoke-others", auth.PermRead},
	{"GET", "/api/meta", auth.PermRead},
	{"GET", "/api/overview", auth.PermRead},
	{"GET", "/api/assets", auth.PermRead},
	{"GET", "/api/scan-targets", auth.PermRead},
	{"POST", "/api/scan-targets/summary", auth.PermRead},
	{"GET", "/api/assets/{host}", auth.PermRead},
	{"GET", "/api/assets/{host}/vulnerability-trends", auth.PermRead},
	{"GET", "/api/vulnerabilities", auth.PermRead},
	{"GET", "/api/vulnerabilities/{id}", auth.PermRead},
	{"GET", "/api/scans", auth.PermRead},
	{"POST", "/api/scans", auth.PermWrite},
	{"GET", "/api/scans/{id}", auth.PermRead},
	{"POST", "/api/scans/{id}/cancel", auth.PermWrite},
	{"GET", "/api/reports", auth.PermRead},
	{"GET", "/api/reports/{id}", auth.PermRead},
	{"GET", "/api/reports/{id}/export", auth.PermRead},
	{"GET", "/api/software/export", auth.PermRead},
	{"GET", "/api/ownership", auth.PermRead},
	{"GET", "/api/ownership/{host}", auth.PermRead},
	{"PUT", "/api/ownership/{host}", auth.PermWrite},
	{"POST", "/api/ownership/bulk", auth.PermWrite},
	{"GET", "/api/remediation", auth.PermRead},
	{"GET", "/api/remediation/summary", auth.PermRead},
	{"GET", "/api/remediation/groups", auth.PermRead},
	{"GET", "/api/metrics", auth.PermRead},
	{"GET", "/api/remediation/policy", auth.PermRead},
	{"PUT", "/api/remediation/policy", auth.PermAdmin},
	{"GET", "/api/remediation/{id}", auth.PermRead},
	{"PATCH", "/api/remediation/{id}", auth.PermWrite},
	{"POST", "/api/remediation/{id}/verify", auth.PermWrite},
	{"POST", "/api/remediation/{id}/accept", auth.PermWrite},
	{"POST", "/api/remediation/groups/action", auth.PermWrite},
	{"GET", "/api/integrations/gitlab", auth.PermRead},
	{"PUT", "/api/integrations/gitlab", auth.PermAdmin},
	{"POST", "/api/integrations/gitlab/test", auth.PermAdmin},
	{"GET", "/api/integrations/gitlab/projects", auth.PermRead},
	{"GET", "/api/integrations/gitlab/users", auth.PermRead},
	{"POST", "/api/integrations/gitlab/preview", auth.PermAdmin},
	{"GET", "/api/integrations/gitlab/tickets", auth.PermRead},
	{"POST", "/api/integrations/gitlab/tickets", auth.PermAdmin},
	{"POST", "/api/integrations/gitlab/group-tickets", auth.PermAdmin},
	{"GET", "/api/settings/ai", auth.PermRead},
	{"PUT", "/api/settings/ai", auth.PermAdmin},
	{"PUT", "/api/settings/ai/credential", auth.PermAdmin},
	{"DELETE", "/api/settings/ai/credential", auth.PermAdmin},
	{"POST", "/api/settings/ai/test", auth.PermAdmin},
	{"GET", "/api/settings/nvd-key", auth.PermRead},
	{"PUT", "/api/settings/nvd-key", auth.PermAdmin},
	{"GET", "/api/intel/sync", auth.PermRead},
	{"GET", "/api/intel/snapshot", auth.PermRead},
	{"GET", "/api/intel/sync/history", auth.PermRead},
	{"POST", "/api/intel/sync/{source}", auth.PermAdmin},
	{"POST", "/api/intel/sync/{source}/cancel", auth.PermAdmin},
	{"GET", "/api/settings/ai/models", auth.PermRead},
	{"POST", "/api/settings/ai/models/refresh", auth.PermAdmin},
	{"GET", "/api/settings/automation", auth.PermRead},
	{"PUT", "/api/settings/automation", auth.PermAdmin},
	{"POST", "/api/settings/automation/preview", auth.PermAdmin},
	{"POST", "/api/settings/automation/run", auth.PermAdmin},
	{"GET", "/api/settings/automation/audit", auth.PermAdmin},
	{"POST", "/api/integrations/gitlab/tickets/{id}/refresh", auth.PermAdmin},
	{"GET", "/api/integrations/ticketing/providers", auth.PermRead},
	{"GET", "/api/integrations/ticketing/{provider}", auth.PermRead},
	{"PUT", "/api/integrations/ticketing/{provider}", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/test", auth.PermAdmin},
	{"GET", "/api/integrations/ticketing/{provider}/projects", auth.PermRead},
	{"GET", "/api/integrations/ticketing/{provider}/users", auth.PermRead},
	{"POST", "/api/integrations/ticketing/{provider}/preview", auth.PermAdmin},
	{"GET", "/api/integrations/ticketing/{provider}/tickets", auth.PermRead},
	{"POST", "/api/integrations/ticketing/{provider}/tickets", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/group-ticket", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/tickets/link", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/tickets/{id}/refresh", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/tickets/{id}/close", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/tickets/{id}/reopen", auth.PermAdmin},
	{"POST", "/api/integrations/ticketing/{provider}/tickets/{id}/comments", auth.PermAdmin},
	{"GET", "/api/feeds", auth.PermRead},
	{"POST", "/api/feeds/update", auth.PermAdmin},
	{"POST", "/api/agents/enroll", auth.PermWrite},
	{"POST", "/api/agents/checkin", auth.PermWrite},
	{"POST", "/api/agents/report", auth.PermWrite},
	{"GET", "/api/agents", auth.PermRead},
	{"POST", "/api/agents/{id}/revoke", auth.PermWrite},
	{"DELETE", "/api/agents/{id}", auth.PermWrite},
	{"POST", "/api/agents/scan-batch", auth.PermWrite},
	{"POST", "/api/agents/scan-status", auth.PermRead},
	{"POST", "/api/agents/{id}/scan", auth.PermWrite},
	{"POST", "/api/agents/{id}/scan/cancel", auth.PermWrite},
	{"POST", "/api/agents/tasks/claim", auth.PermWrite},
	{"POST", "/api/agents/tasks/complete", auth.PermWrite},
	{"POST", "/api/agents/tasks/requeue", auth.PermWrite},
	{"GET", "/api/agent/download/{version}/{asset}", auth.PermRead},
	{"GET", "/api/agents/{id}/events", auth.PermRead},
	{"POST", "/api/agents/enroll-token", auth.PermAdmin},
	{"POST", "/api/agents/enroll-token/rotate", auth.PermAdmin},
	{"GET", "/api/access/me", auth.PermRead},
	{"GET", "/api/users", auth.PermRead},
	{"POST", "/api/users", auth.PermAdmin},
	{"PATCH", "/api/users/{username}", auth.PermAdmin},
	{"DELETE", "/api/users/{username}", auth.PermAdmin},
	{"POST", "/api/users/{username}/sessions/revoke", auth.PermAdmin},
	{"GET", "/api/audit", auth.PermAdmin},
	{"GET", "/api/audit/export", auth.PermAdmin},
	{"GET", "/api/operations/metrics", auth.PermAdmin},
	{"POST", "/api/maintenance/run", auth.PermAdmin},
	{"POST", "/api/maintenance/backup", auth.PermAdmin},
	{"GET", "/api/settings", auth.PermRead},
	{"PUT", "/api/settings", auth.PermAdmin},
	{"POST", "/api/ask", auth.PermWrite},
	{"POST", "/api/vulnerabilities/{id}/feedback", auth.PermWrite},
	{"GET", "/api/vulnerabilities/{id}/history", auth.PermRead},
	{"DELETE", "/api/vulnerabilities/{id}/feedback", auth.PermWrite},
	{"GET", "/api/improvements", auth.PermRead},
	{"GET", "/api/improvements/{id}", auth.PermRead},
	{"POST", "/api/improvements/{id}/transition", auth.PermWrite},
	{"POST", "/api/improvements/{id}/evaluate", auth.PermWrite},
	{"GET", "/api/quality", auth.PermRead},
	{"GET", "/api/feedback/export", auth.PermRead},
}

func routePath(pattern string) string {
	re := regexp.MustCompile(`\{[^}]+\}`)
	return re.ReplaceAllString(pattern, "x")
}

func TestEveryRegisteredRouteHasExpectedPermission(t *testing.T) {
	source, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatalf("read route registrations: %v", err)
	}
	re := regexp.MustCompile(`HandleFunc\("([A-Z]+) ([^"]+)"`)
	registered := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(source), -1) {
		registered[m[1]+" "+m[2]] = true
	}
	seen := map[string]bool{}
	for _, tc := range routePermissions {
		key := tc.method + " " + tc.pattern
		if !registered[key] {
			t.Errorf("permission table lists unregistered route %s", key)
		}
		seen[key] = true
		r := httptest.NewRequest(tc.method, routePath(tc.pattern), nil)
		if got := requiredPermission(r); got != tc.want {
			t.Errorf("%s permission = %s, want %s", key, got.String(), tc.want.String())
		}
	}
	for key := range registered {
		if !seen[key] {
			t.Errorf("registered route %s is missing from the permission table", key)
		}
	}
}

func TestAdminConfigurationRoutesCoverAllChildren(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         auth.Permission
	}{
		{"PUT", "/api/settings", auth.PermAdmin},
		{"PUT", "/api/settings/ai", auth.PermAdmin},
		{"DELETE", "/api/settings/ai/credential", auth.PermAdmin},
		{"POST", "/api/settings/ai/test", auth.PermAdmin},
		{"PUT", "/api/settings/nvd-key", auth.PermAdmin},
		{"PUT", "/api/settings/automation", auth.PermAdmin},
		{"POST", "/api/settings/automation/run", auth.PermAdmin},
		{"PUT", "/api/settings/future-route", auth.PermAdmin},
		{"PUT", "/api/remediation/policy", auth.PermAdmin},
		{"POST", "/api/feeds/update", auth.PermAdmin},
		{"POST", "/api/ask", auth.PermWrite},
		{"GET", "/api/settings/ai", auth.PermRead},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if got := requiredPermission(r); got != tc.want {
			t.Errorf("%s %s permission = %s, want %s", tc.method, tc.path, got.String(), tc.want.String())
		}
	}
}

// TestAdminMutationsRequireAdminRole exercises the routes operators could
// previously reach (AI settings/credentials, NVD key, automation, SLA policy)
// with real cookies. A 403 is required for both operator and viewer; admin
// must not be refused.
func TestAdminMutationsRequireAdminRole(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	if _, err := srv.auth.AddUser("dana", "another-long-password", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	admin := signIn(t, h, "admin", testPassword)
	operator := signIn(t, h, "dana", "another-long-password")
	viewer := signIn(t, h, "victor", "another-long-password")

	mutations := []struct{ method, path, body string }{
		{"PUT", "/api/settings", `{"policy":{"fail_on":"high"}}`},
		{"PUT", "/api/settings/ai", `{}`},
		{"PUT", "/api/settings/ai/credential", `{"provider":"openai","key":"x"}`},
		{"DELETE", "/api/settings/ai/credential", ``},
		{"POST", "/api/settings/ai/test", `{}`},
		{"PUT", "/api/settings/nvd-key", `{"key":""}`},
		{"PUT", "/api/settings/automation", `{}`},
		{"POST", "/api/settings/automation/preview", `{}`},
		{"POST", "/api/settings/automation/run", `{}`},
		{"POST", "/api/settings/ai/models/refresh", `{"provider":"openai"}`},
		{"PUT", "/api/remediation/policy", `{}`},
		{"POST", "/api/feeds/update", ``},
		{"PUT", "/api/integrations/gitlab", `{"enabled":false}`},
		{"POST", "/api/intel/sync/cves", ``},
		{"POST", "/api/agents/enroll-token", ``},
		{"POST", "/api/users/dana/sessions/revoke", ``},
		{"POST", "/api/maintenance/run", ``},
	}
	for _, tc := range mutations {
		for name, c := range map[string]*http.Cookie{"operator": operator, "viewer": viewer} {
			if code := withCookie(t, h, tc.method, tc.path, tc.body, c); code != http.StatusForbidden {
				t.Errorf("%s %s %s = %d, want 403", name, tc.method, tc.path, code)
			}
		}
	}
	// Admin reaches the configuration handlers (a 400/409/200 proves role
	// enforcement did not refuse; side-effectful routes are covered above).
	for _, tc := range []struct{ method, path, body string }{
		{"PUT", "/api/settings/ai", `{}`},
		{"PUT", "/api/settings/nvd-key", `{"key":""}`},
		{"PUT", "/api/settings/automation", `{}`},
		{"PUT", "/api/remediation/policy", `{}`},
	} {
		if code := withCookie(t, h, tc.method, tc.path, tc.body, admin); code == http.StatusForbidden {
			t.Errorf("admin %s %s refused with 403", tc.method, tc.path)
		}
	}
	// Viewers cannot trigger /api/ask; operators are permitted (not refused).
	if code := withCookie(t, h, "POST", "/api/ask", `{"question":"status"}`, viewer); code != http.StatusForbidden {
		t.Errorf("viewer /api/ask = %d, want 403", code)
	}
	if code := withCookie(t, h, "POST", "/api/ask", `{"question":""}`, operator); code == http.StatusForbidden {
		t.Error("operator was refused /api/ask")
	}
}
