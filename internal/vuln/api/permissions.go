package api

import (
	"net/http"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
)

// requiredPermission maps a request onto the role level it needs.
//
// One table instead of a check in every handler: a new route inherits the right level by
// being a read or a write, and the exceptions (accounts, configuration, maintenance) are
// listed here where they can be reviewed together. The default for an unrecognised
// mutation is PermWrite — failing closed on reads would make new endpoints unusable, while
// failing open on writes would be a hole.
func requiredPermission(r *http.Request) auth.Permission {
	path := r.URL.Path
	method := r.Method
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		// Audit trails are sensitive operational evidence: only administrators
		// may read the global diary or its export. Automation audit lives under
		// settings and is likewise admin-only.
		if path == "/api/audit" || strings.HasPrefix(path, "/api/audit/") ||
			path == "/api/settings/automation/audit" || path == "/api/operations/metrics" {
			return auth.PermAdmin
		}
		return auth.PermRead
	}
	switch {
	case path == "/api/account" || strings.HasPrefix(path, "/api/account/"):
		// Personal account controls (profile, password, own sessions) belong
		// to every authenticated role; the handler still requires a password
		// session for mutations.
		return auth.PermRead
	case strings.HasPrefix(path, "/api/users"), strings.HasPrefix(path, "/api/access"):
		return auth.PermAdmin
	case path == "/api/settings" || strings.HasPrefix(path, "/api/settings/"),
		strings.HasPrefix(path, "/api/integrations/"):
		// Configuration — AI provider credentials/settings, automation policy,
		// NVD key, ticketing/integration credentials — is administrator-only.
		// The exact path and every child route are covered so new settings
		// endpoints inherit admin instead of falling through to operator.
		return auth.PermAdmin
	case path == "/api/remediation/policy":
		// SLA and routing policy changes affect the whole fleet.
		return auth.PermAdmin
	case strings.HasPrefix(path, "/api/maintenance/"):
		return auth.PermAdmin
	case path == "/api/feeds/update":
		// Updating the intelligence feeds mutates the assessment substrate,
		// just like /api/intel/sync.
		return auth.PermAdmin
	case strings.HasPrefix(path, "/api/intel/sync"):
		// Starting or cancelling intelligence synchronization changes the
		// assessment substrate; read-only users see the status only.
		return auth.PermAdmin
	case path == "/api/scan-targets/summary", path == "/api/agents/scan-status":
		// A read-only summary over a caller-supplied selection; POST keeps a
		// large selection out of the URL without granting write authority.
		return auth.PermRead
	case path == "/api/agents/enroll-token" || strings.HasPrefix(path, "/api/agents/enroll-token/"):
		// Minting an enrollment token creates a credential for a new machine.
		return auth.PermAdmin
	case path == "/api/auth/logout-all":
		// Ending one's own sessions is allowed to every authenticated role.
		return auth.PermRead
	case path == "/api/ask":
		// Ask Guard runs an analysis query and may consult configured AI;
		// operators can ask, viewers cannot trigger outbound model calls.
		return auth.PermWrite
	}
	return auth.PermWrite
}
