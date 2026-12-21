package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
)

// Self-service account endpoints. A signed-in person can read and edit their
// own profile, rotate their password and end other sessions; these operations
// belong to the account owner, not to an administrator, so they are allowed
// for every authenticated role. The middleware enforces authentication and
// CSRF; the handlers enforce that the caller actually has a password session.
const (
	applicationName       = "Clanker Guard"
	tokenPrincipalName    = "api-token"
	tokenPrincipalDisplay = "API Token"
	maxAccountBodyBytes   = 16 << 10
)

type accountSecurity struct {
	SessionTTL     string `json:"session_ttl,omitempty"`
	SessionIdleTTL string `json:"session_idle_ttl,omitempty"`
	ActiveSessions int    `json:"active_sessions"`
}

type accountView struct {
	Authenticated     bool            `json:"authenticated"`
	Principal         string          `json:"principal"`
	Username          string          `json:"username"`
	FullName          string          `json:"full_name"`
	DisplayName       string          `json:"display_name"`
	Email             string          `json:"email"`
	Organization      string          `json:"organization"`
	Role              string          `json:"role"`
	Permissions       map[string]bool `json:"permissions"`
	Application       string          `json:"application"`
	CreatedAt         string          `json:"created_at,omitempty"`
	UpdatedAt         string          `json:"updated_at,omitempty"`
	CanEditProfile    bool            `json:"can_edit_profile"`
	CanChangePassword bool            `json:"can_change_password"`
	Security          accountSecurity `json:"security"`
}

func permissionsForRole(role auth.Role) map[string]bool {
	return map[string]bool{
		"read":  role.Allows(auth.PermRead),
		"write": role.Allows(auth.PermWrite),
		"admin": role.Allows(auth.PermAdmin),
	}
}

// displayName prefers the full name on the account and falls back to the
// username so an older account created before profile fields existed still has
// a stable label until its owner fills one in.
func displayNameFor(fullName, username string) string {
	if v := strings.TrimSpace(fullName); v != "" {
		return v
	}
	if v := strings.TrimSpace(username); v != "" {
		return v
	}
	return "Account"
}

func (s *Server) accountForRequest(r *http.Request) accountView {
	method, sess := s.authenticate(r)
	view := accountView{
		Application: applicationName,
		Permissions: permissionsForRole(""),
		Security: accountSecurity{
			SessionTTL:     s.opts.SessionTTL.String(),
			SessionIdleTTL: s.opts.SessionIdleTTL.String(),
		},
	}
	switch method {
	case authViaCookie:
		view.Authenticated = true
		view.Principal = "password"
		view.Username = sess.Username
		if s.auth != nil {
			if u, err := s.auth.PublicUserFor(sess.Username); err == nil {
				view.Username = u.Username
				view.FullName = u.FullName
				view.Email = u.Email
				view.Organization = u.Organization
				view.Role = string(u.Role)
				view.CreatedAt = u.CreatedAt.UTC().Format(time.RFC3339)
				view.UpdatedAt = u.UpdatedAt.UTC().Format(time.RFC3339)
				view.Security.ActiveSessions = len(s.auth.SessionsFor(u.Username, s.opts.Now()))
			}
		}
		if view.Role == "" {
			view.Role = string(sess.Role)
		}
		role, _ := auth.ParseRole(view.Role)
		view.Permissions = permissionsForRole(role)
		view.DisplayName = displayNameFor(view.FullName, view.Username)
		view.CanEditProfile = true
		view.CanChangePassword = s.auth != nil
	case authViaToken:
		view.Authenticated = true
		view.Principal = "token"
		view.Username = tokenPrincipalName
		view.FullName = tokenPrincipalDisplay
		view.DisplayName = tokenPrincipalDisplay
		view.Role = string(auth.RoleAdmin)
		view.Permissions = permissionsForRole(auth.RoleAdmin)
	case authNone:
		// A loopback deployment with no credential configured can still open
		// the page, but it has no account to edit. Authentication middleware
		// already rejects this branch when any credential is configured.
		view.Principal = "local"
		view.DisplayName = "Local access"
	}
	return view
}

func (s *Server) handleAccountGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.accountForRequest(r))
}

// handleAccountUpdate edits the signed-in person's own profile fields.
func (s *Server) handleAccountUpdate(w http.ResponseWriter, r *http.Request) {
	method, sess := s.authenticate(r)
	if method != authViaCookie || s.auth == nil {
		writeError(w, http.StatusBadRequest, "password_session_required",
			"sign in with a password account to edit profile details")
		return
	}
	var body struct {
		FullName     *string `json:"full_name"`
		Email        *string `json:"email"`
		Organization *string `json:"organization"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAccountBodyBytes)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if body.FullName == nil && body.Email == nil && body.Organization == nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "nothing to change: send full_name, email or organization")
		return
	}
	current, err := s.auth.PublicUserFor(sess.Username)
	if err != nil {
		writeError(w, http.StatusNotFound, "account_missing", "the signed-in account no longer exists")
		return
	}
	fullName, email, organization := current.FullName, current.Email, current.Organization
	if body.FullName != nil {
		fullName = *body.FullName
	}
	if body.Email != nil {
		email = *body.Email
	}
	if body.Organization != nil {
		organization = *body.Organization
	}
	updated, err := s.auth.UpdateProfile(sess.Username, fullName, email, organization)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrUserMissing):
			writeError(w, http.StatusNotFound, "account_missing", "the signed-in account no longer exists")
		case errors.Is(err, auth.ErrInvalidProfile):
			msg := strings.TrimPrefix(err.Error(), auth.ErrInvalidProfile.Error()+": ")
			writeError(w, http.StatusBadRequest, "invalid_profile", msg)
		default:
			s.log.Error("update account profile", "user", sess.Username, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "could not save the profile")
		}
		return
	}
	s.auditAs(r, updated.Username, "account.profile_update", updated.Username,
		"full_name_set="+boolStr(strings.TrimSpace(updated.FullName) != "")+
			" email_set="+boolStr(strings.TrimSpace(updated.Email) != "")+
			" organization_set="+boolStr(strings.TrimSpace(updated.Organization) != ""))
	writeJSON(w, http.StatusOK, s.accountForRequest(r))
}

// handleAccountPassword rotates the signed-in account's password. The current
// session is re-issued so the person stays signed in, while every other
// session (and every older cookie) is invalidated by the epoch bump.
func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	method, sess := s.authenticate(r)
	if method != authViaCookie || s.auth == nil {
		writeError(w, http.StatusBadRequest, "password_session_required",
			"sign in with a password account to change its password")
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAccountBodyBytes)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	// Verify the current password before accepting a new one. This is an
	// authenticated endpoint, so a generic 400 (not 401) keeps the client from
	// interpreting a typo as an expired session and forcing a re-login.
	u, ok := s.auth.Verify(sess.Username, body.CurrentPassword)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_current_password", "current password is incorrect")
		return
	}
	if body.NewPassword == body.CurrentPassword {
		writeError(w, http.StatusBadRequest, "password_unchanged", "choose a password different from the current one")
		return
	}
	if err := auth.ValidateCredentials(u.Username, body.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_password", err.Error())
		return
	}
	if _, err := s.auth.SetPassword(sess.Username, body.NewPassword); err != nil {
		s.log.Error("change account password", "user", sess.Username, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not change the password")
		return
	}
	value, expires, err := s.auth.SignSessionTTL(sess.Username, s.opts.Now(), s.opts.SessionTTL, s.opts.SessionIdleTTL)
	if err != nil {
		// The password did change, but no replacement cookie could be issued.
		// Clear the now-invalid cookie so the UI sends the person to sign in.
		s.log.Error("re-issue session after password change", "user", sess.Username, "err", err)
		s.clearSessionCookie(w, r)
		writeError(w, http.StatusInternalServerError, "session_error",
			"password changed; sign in again with the new password")
		return
	}
	s.setSessionCookie(w, r, value, expires)
	s.auditAs(r, u.Username, "account.password_change", u.Username, "sessions invalidated and current session re-issued")
	writeJSON(w, http.StatusOK, map[string]any{
		"changed":              true,
		"sessions_invalidated": true,
		"expires_at":           expires.UTC().Format(time.RFC3339),
	})
}

// handleAccountRevokeOtherSessions keeps the current browser signed in and
// ends every other session for the account.
func (s *Server) handleAccountRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	method, sess := s.authenticate(r)
	if method != authViaCookie || s.auth == nil {
		writeError(w, http.StatusBadRequest, "password_session_required",
			"sign in with a password account to manage its sessions")
		return
	}
	revoked, err := s.auth.RevokeOtherSessions(sess.Username, sess.SessionID, s.opts.Now())
	if err != nil {
		s.log.Error("revoke other sessions", "user", sess.Username, "err", err)
		writeError(w, http.StatusInternalServerError, "session_error", "could not revoke sessions")
		return
	}
	s.auditAs(r, sess.Username, "account.sessions_revoke", sess.Username, "revoked_other="+strconv.Itoa(revoked))
	writeJSON(w, http.StatusOK, map[string]any{"revoked": revoked, "current_kept": true})
}
