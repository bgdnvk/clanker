package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
)

// The dashboard supports two ways in, and they answer different needs:
//
//   - session cookie — the browser signs in once on /login with the password set
//     by `clanker vuln auth set-password`, and stays signed in until the cookie
//     expires. This is the path a human uses.
//   - X-Guard-Token — a shared secret for scripts, the endpoint agent and
//     pre-password deployments. It is unchanged so existing automation keeps
//     working.
//
// Nothing here weakens the old behaviour: a loopback server with neither
// configured still needs no credentials at all.
const sessionCookieName = "guard_session"

const (
	// loginMaxFailures is how many wrong passwords an address may try inside
	// loginLimitWindow before further attempts are refused outright.
	loginMaxFailures = 10
	loginLimitWindow = 15 * time.Minute
	// loginLimiterMaxIPs bounds memory if requests arrive from many addresses.
	loginLimiterMaxIPs = 1024
	// maxLoginBodyBytes is generous for a JSON credential pair and small enough
	// that a hostile client cannot make the server buffer much.
	maxLoginBodyBytes = 8 << 10
)

// publicAPIPaths stay reachable without a dashboard credential. They are
// deliberately the only ones: /api/health exposes liveness, the auth endpoints
// must work before a session exists, and the agent endpoints authenticate with an
// agent bearer token inside the handler (an endpoint has no browser session).
var publicAPIPaths = map[string]bool{
	"/api/health":         true,
	"/api/ready":          true,
	"/api/auth/session":   true,
	"/api/auth/login":     true,
	"/api/auth/logout":    true,
	"/api/agents/enroll":  true,
	"/api/agents/checkin": true,
	"/api/agents/report":  true,
	// Work is pulled by the agent, authenticated with its own token in the handler.
	"/api/agents/tasks/claim":    true,
	"/api/agents/tasks/requeue":  true,
	"/api/agent/download/":       true,
	"/api/agents/tasks/complete": true,
	// The intelligence snapshot is pulled by enrolled agents with their bearer
	// token; dashboard sessions reach it through the same handler.
	"/api/intel/snapshot": true,
}

type authMethod int

const (
	authNone authMethod = iota
	authViaCookie
	authViaToken
)

// authRequired reports whether any credential is configured. When it is false
// the deployment is unauthenticated (loopback development) and every route is
// open, exactly as before password support existed.
func (s *Server) authRequired() bool {
	return s.opts.Token != "" || s.auth != nil
}

// authenticate accepts either a valid session cookie or the API token. A
// cookie-authenticated request is additionally subject to
// cookieMutationAllowed: see the middleware.
func (s *Server) authenticate(r *http.Request) (authMethod, auth.Session) {
	if s.auth != nil {
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			if sess, err := s.auth.Session(c.Value, s.opts.Now()); err == nil {
				return authViaCookie, sess
			}
		}
	}
	if s.opts.Token != "" {
		// Constant time so the token cannot be recovered byte-by-byte from
		// response latency across many requests.
		got := []byte(strings.TrimSpace(r.Header.Get("X-Guard-Token")))
		want := []byte(s.opts.Token)
		if len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1 {
			return authViaToken, auth.Session{}
		}
	}
	return authNone, auth.Session{}
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	resp := authSessionResponse{
		Required:       s.authRequired(),
		Methods:        map[string]bool{"password": s.auth != nil, "token": s.opts.Token != ""},
		SessionTTL:     s.opts.SessionTTL.String(),
		SessionIdleTTL: s.opts.SessionIdleTTL.String(),
	}
	method, sess := s.authenticate(r)
	switch method {
	case authViaCookie:
		resp.Authenticated = true
		resp.Principal = "password"
		resp.Username = sess.Username
		resp.Role = string(sess.Role)
		resp.ExpiresAt = sess.ExpiresAt.Format(time.RFC3339)
		resp.Permissions = permissionsForRole(sess.Role)
		if s.auth != nil {
			if u, err := s.auth.PublicUserFor(sess.Username); err == nil {
				resp.Username = u.Username
				resp.FullName = u.FullName
				resp.Email = u.Email
				resp.Organization = u.Organization
				resp.Role = string(u.Role)
				resp.Permissions = permissionsForRole(u.Role)
			}
		}
	case authViaToken:
		// The shared token is a deployment secret: it has always been able to do
		// everything, and pretending otherwise would break existing scripts.
		resp.Principal = "token"
		resp.Username = tokenPrincipalName
		resp.FullName = tokenPrincipalDisplay
		resp.Role = string(auth.RoleAdmin)
		resp.Permissions = permissionsForRole(auth.RoleAdmin)
		resp.Authenticated = true
	}
	// An anonymous caller learns whether a password exists (it has to: that is
	// how the login page knows what to render) but never the account name.
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeError(w, http.StatusConflict, "password_auth_disabled",
			"this server has no password configured; run `clanker vuln auth set-password` and restart it")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	now := s.opts.Now()
	ip := s.clientIP(r)
	if retryAfter, blocked := s.logins.blocked(ip, now); blocked {
		// Retry-After lets a well-behaved client back off instead of hammering.
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.log.Warn("sign-in rate limited", "remote", ip, "retry_after", retryAfter.String())
		s.auditAs(r, "anonymous", "auth.login_rate_limited", "", "retry_after="+retryAfter.String())
		writeError(w, http.StatusTooManyRequests, "too_many_attempts",
			"too many failed sign-in attempts; wait a few minutes and try again")
		return
	}
	username := strings.TrimSpace(body.Username)
	user, ok := s.auth.Verify(username, body.Password)
	if !ok {
		s.logins.fail(ip, now)
		// One message for both causes: distinguishing them would confirm which
		// usernames exist, and would tell an attacker that an account is disabled.
		s.log.Warn("sign-in rejected", "remote", ip, "user", username)
		s.auditAs(r, "anonymous", "auth.login_failed", username, "invalid credentials")
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid username or password")
		return
	}
	s.auditAs(r, user.Username, "auth.login", user.Username, "role="+string(user.Role))
	value, expires, err := s.auth.SignSessionTTL(user.Username, now, s.opts.SessionTTL, s.opts.SessionIdleTTL)
	if err != nil {
		s.log.Error("sign a session", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create a session")
		return
	}
	s.logins.reset(ip)
	s.setSessionCookie(w, r, value, expires)
	s.log.Info("sign-in succeeded", "remote", ip, "user", user.Username, "role", user.Role,
		"expires", expires.Format(time.RFC3339))
	writeJSON(w, http.StatusOK, authSessionResponse{
		Authenticated:  true,
		Required:       true,
		Principal:      "password",
		Username:       user.Username,
		FullName:       user.FullName,
		Email:          user.Email,
		Organization:   user.Organization,
		Role:           string(user.Role),
		Permissions:    permissionsForRole(user.Role),
		ExpiresAt:      expires.Format(time.RFC3339),
		Methods:        map[string]bool{"password": true, "token": s.opts.Token != ""},
		SessionTTL:     s.opts.SessionTTL.String(),
		SessionIdleTTL: s.opts.SessionIdleTTL.String(),
	})
}

// authFilePath is the credential path, empty when password sign-in is off.
func (s *Server) authFilePath() string {
	if s.auth == nil {
		return ""
	}
	return s.auth.Path()
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	// A session cookie that arrived cross-site must not be destroyed by that site:
	// forced logout is not a breach, but it is still someone else acting on the
	// user's session. Requests without a cookie (a stale tab, a script) are fine.
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" && !cookieMutationAllowed(r) {
		s.log.Warn("cross-site logout refused", "origin", r.Header.Get("Origin"), "remote", s.clientIP(r))
		writeError(w, http.StatusForbidden, "cross_site_request", "sign out from the dashboard itself")
		return
	}
	// Deliberately unauthenticated and idempotent: signing out of an already
	// expired session must not fail, or the UI would trap the user.
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" && s.auth != nil {
		if _, rerr := s.auth.RevokeSession(c.Value, s.opts.Now()); rerr != nil {
			s.log.Warn("could not persist session revocation", "err", rerr)
		}
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

// handleAuthSessions lists active sessions. A password session sees its own
// sessions; the shared deployment token acts as an administrator and may list
// all sessions (optionally filtered by ?username=).
func (s *Server) handleAuthSessions(w http.ResponseWriter, r *http.Request) {
	type sessionView struct {
		ID         string `json:"id"`
		Username   string `json:"username,omitempty"`
		IssuedAt   string `json:"issued_at"`
		LastSeenAt string `json:"last_seen_at"`
		ExpiresAt  string `json:"expires_at"`
		Current    bool   `json:"current"`
	}
	method, sess := s.authenticate(r)
	username := ""
	if method == authViaCookie {
		username = sess.Username
	} else if method == authViaToken || !s.authRequired() {
		username = strings.TrimSpace(r.URL.Query().Get("username"))
	} else {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in to list sessions")
		return
	}
	views := make([]sessionView, 0)
	if s.auth != nil {
		for _, info := range s.auth.SessionsFor(username, s.opts.Now()) {
			views = append(views, sessionView{
				ID: info.ID, Username: info.Username,
				IssuedAt: info.IssuedAt.Format(time.RFC3339), LastSeenAt: info.LastSeenAt.Format(time.RFC3339),
				ExpiresAt: info.ExpiresAt.Format(time.RFC3339),
				Current:   method == authViaCookie && info.ID == sess.SessionID,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions":         views,
		"session_ttl":      s.opts.SessionTTL.String(),
		"session_idle_ttl": s.opts.SessionIdleTTL.String(),
	})
}

// handleAuthLogoutAll revokes every session for the signed-in account. It is
// available to every authenticated role because ending one's own sessions is
// not an administrative privilege.
func (s *Server) handleAuthLogoutAll(w http.ResponseWriter, r *http.Request) {
	method, sess := s.authenticate(r)
	if s.auth != nil && method == authViaCookie && sess.Username != "" {
		revoked, err := s.auth.RevokeAllSessions(sess.Username)
		if err != nil {
			s.log.Warn("could not persist revoking all sessions", "user", sess.Username, "err", err)
			writeError(w, http.StatusInternalServerError, "session_error", "could not revoke sessions")
			return
		}
		s.auditAs(r, sess.Username, "auth.logout_all", sess.Username, fmt.Sprintf("revoked=%d", revoked))
		s.clearSessionCookie(w, r)
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false, "revoked": revoked})
		return
	}
	if !s.authRequired() {
		s.clearSessionCookie(w, r)
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false, "revoked": 0})
		return
	}
	writeError(w, http.StatusBadRequest, "password_session_required",
		"use an administrator session to revoke another account's sessions")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows direct TLS or trusted proxy header
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(expires.Sub(s.opts.Now()).Seconds()),
		HttpOnly: true, // unreadable from JavaScript, so XSS cannot exfiltrate it
		SameSite: http.SameSiteStrictMode,
		Secure:   s.requestIsHTTPS(r),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows direct TLS or trusted proxy header
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.requestIsHTTPS(r),
	})
}

type authSessionResponse struct {
	Authenticated bool   `json:"authenticated"`
	Required      bool   `json:"required"`
	Principal     string `json:"principal,omitempty"`
	Username      string `json:"username,omitempty"`
	FullName      string `json:"full_name,omitempty"`
	Email         string `json:"email,omitempty"`
	Organization  string `json:"organization,omitempty"`
	// Role is the caller's current role, read from the store on every request so a
	// demotion applies to a live session instead of when the cookie expires.
	Role           string          `json:"role,omitempty"`
	Permissions    map[string]bool `json:"permissions,omitempty"`
	ExpiresAt      string          `json:"expires_at,omitempty"`
	SessionTTL     string          `json:"session_ttl,omitempty"`
	SessionIdleTTL string          `json:"session_idle_ttl,omitempty"`
	Methods        map[string]bool `json:"methods"`
}

// cookieMutationAllowed blocks cross-site state changes that ride on a session
// cookie. SameSite=Strict already stops browsers sending the cookie
// cross-site; this is the second lock, and it also covers SameSite bypasses in
// older clients. Token-authenticated requests are exempt: a cross-origin page
// cannot set X-Guard-Token, so they are not CSRF-able.
func cookieMutationAllowed(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	// Modern browsers always send Sec-Fetch-Site for fetch/form submissions. If
	// neither header is present the request did not come from a browser page
	// carrying a cookie, so a cookie-authenticated mutation is refused.
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	default:
		return false
	}
}

// requestIsHTTPS reports whether the browser-facing request arrived over HTTPS.
// Behind a TLS-terminating proxy the forwarded scheme is only believed when the
// immediate peer is in the configured trusted-proxy list; any client can send
// X-Forwarded-Proto, so trusting it unconditionally would let an HTTP request
// spoof Secure cookies, HSTS, and install-command URLs.
func (s *Server) requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer := hostOnly(r.RemoteAddr)
	ip := net.ParseIP(peer)
	if ip == nil || s == nil || !s.isTrustedProxy(ip) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// clientIP resolves the address a request came from.
//
// X-Forwarded-For is honoured only when the immediate peer is a configured
// trusted proxy: otherwise any client could forge the header and escape the login
// rate limit. The list is walked right to left so the leftmost (client-supplied)
// entries cannot be used to impersonate someone else.
func (s *Server) clientIP(r *http.Request) string {
	peer := hostOnly(r.RemoteAddr)
	ip := net.ParseIP(peer)
	if ip == nil || !s.isTrustedProxy(ip) {
		return peer
	}
	xff := r.Header.Get("X-Forwarded-For")
	if strings.TrimSpace(xff) == "" {
		return peer
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := net.ParseIP(strings.TrimSpace(parts[i]))
		if candidate == nil {
			continue
		}
		if s.isTrustedProxy(candidate) {
			// Another proxy in the chain; keep looking left.
			continue
		}
		return candidate.String()
	}
	return peer
}

func (s *Server) isTrustedProxy(ip net.IP) bool {
	for _, network := range s.trustedProxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func hostOnly(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// parseTrustedProxies turns the configured proxy list into networks.
func parseTrustedProxies(entries []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, raw := range entries {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if !strings.Contains(item, "/") {
				if ip := net.ParseIP(item); ip != nil {
					bits := 32
					if ip.To4() == nil {
						bits = 128
					}
					item = fmt.Sprintf("%s/%d", ip.String(), bits)
				}
			}
			_, network, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy %q: %w", item, err)
			}
			out = append(out, network)
		}
	}
	return out, nil
}

// loginLimiter throttles password guessing per source address.
type loginLimiter struct {
	mu     sync.Mutex
	byIP   map[string]*loginWindow
	max    int
	window time.Duration
}

type loginWindow struct {
	failures int
	reset    time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{byIP: map[string]*loginWindow{}, max: max, window: window}
}

// blocked reports whether ip has spent its attempts, and how long until it may
// try again.
func (l *loginLimiter) blocked(ip string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.byIP[ip]
	if !ok || !now.Before(w.reset) || w.failures < l.max {
		return 0, false
	}
	return w.reset.Sub(now), true
}

func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.byIP[ip]
	if !ok || !now.Before(w.reset) {
		w = &loginWindow{reset: now.Add(l.window)}
		l.byIP[ip] = w
	}
	w.failures++
	if len(l.byIP) > loginLimiterMaxIPs {
		l.sweepLocked(now)
	}
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byIP, ip)
}

func (l *loginLimiter) sweepLocked(now time.Time) {
	for ip, w := range l.byIP {
		if !now.Before(w.reset) {
			delete(l.byIP, ip)
		}
	}
}
