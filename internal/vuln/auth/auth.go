// Package auth stores Clanker Guard's local accounts and signs browser session cookies.
//
// It started as a single username/password pair and has grown into a small user table with
// three roles, because one shared login cannot answer "who accepted this risk". The on-disk
// format is versioned: a file written by an older build (one credential) is migrated on load
// and written back in the new shape, so upgrading does not lock anybody out.
//
// Roles are read from the store on every request rather than carried in the cookie. That
// costs one map lookup and means a demotion takes effect immediately instead of when the
// session expires.
//
// Sessions are stateless — an HMAC-SHA256 over a small JSON payload — so restarting the
// server does not sign anybody out. Each user carries a session epoch that is bumped when
// their password changes or the account is disabled: their existing cookies stop working
// without disturbing anyone else.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/bgdnvk/clanker/internal/securefile"
)

const (
	// MinPasswordLength is the shortest accepted password. Length is the only
	// requirement enforced: composition rules produce predictable passwords
	// ("Password1!") without adding real strength.
	MinPasswordLength = 10
	// MaxPasswordBytes is bcrypt's hard input limit. Longer passwords are
	// rejected instead of silently truncated, because truncation would make two
	// different passwords interchangeable.
	MaxPasswordBytes = 72
	// MaxUsernameLength bounds the account name printed in the UI and logs.
	MaxUsernameLength = 64
	// MaxFullNameLength bounds the display name shown in the profile menu.
	MaxFullNameLength = 120
	// MaxEmailLength is the RFC upper bound for an email address.
	MaxEmailLength = 254
	// MaxOrganizationLength bounds the optional organisation/tenant label.
	MaxOrganizationLength = 120
	// MaxUsers bounds the account list; this is a dashboard, not a directory.
	MaxUsers = 100
	// DefaultSessionTTL is the absolute lifetime of a browser session.
	DefaultSessionTTL = 30 * 24 * time.Hour
	// DefaultSessionIdleTTL ends a session after inactivity even when its
	// absolute lifetime has not elapsed.
	DefaultSessionIdleTTL = 2 * time.Hour

	sessionVersion = "v1"
	fileVersion    = 2
	bcryptCost     = bcrypt.DefaultCost
)

// dummyHash keeps a wrong username as expensive to test as a wrong password, so
// response timing cannot be used to discover which account names exist.
const dummyHash = "$2a$10$UU39lAXHnvWTFFNlTmlByeZkQgYmbUSF4KhCNcuEaxPOon7lex9MW"

var (
	// ErrNotConfigured means no credential file exists yet: password login is
	// switched off and the server falls back to loopback-only or token auth.
	ErrNotConfigured = errors.New("password authentication is not configured")
	// ErrInvalidSession covers every reason a cookie is not usable (bad
	// signature, malformed payload, expired). Callers must not distinguish them
	// in a response: the client's only correct reaction is to sign in again.
	ErrInvalidSession = errors.New("session is invalid or expired")
	// ErrUserExists, ErrUserMissing and ErrLastAdmin are the account-management
	// refusals an operator can act on.
	ErrUserExists  = errors.New("that username already exists")
	ErrUserMissing = errors.New("no such user")
	ErrLastAdmin   = errors.New("this is the last active administrator; add another admin first")
	// ErrInvalidProfile wraps validation failures for the optional profile
	// fields, so the API can distinguish them from storage errors.
	ErrInvalidProfile = errors.New("invalid profile")
)

// Role is what an account may do.
type Role string

const (
	// RoleViewer can read everything and change nothing.
	RoleViewer Role = "viewer"
	// RoleOperator does the work: assign, accept risk, verify, ticket, scan.
	RoleOperator Role = "operator"
	// RoleAdmin also manages accounts and configuration.
	RoleAdmin Role = "admin"
)

// ParseRole validates a role name from a request or a CLI flag.
func ParseRole(raw string) (Role, error) {
	switch Role(strings.ToLower(strings.TrimSpace(raw))) {
	case RoleViewer:
		return RoleViewer, nil
	case RoleOperator:
		return RoleOperator, nil
	case RoleAdmin:
		return RoleAdmin, nil
	default:
		return "", fmt.Errorf("role must be viewer, operator or admin")
	}
}

// Permission is the level a request needs.
type Permission int

const (
	// PermRead is any authenticated read.
	PermRead Permission = iota
	// PermWrite changes security data: assignments, states, tickets, scans.
	PermWrite
	// PermAdmin changes accounts or the integration and policy configuration.
	PermAdmin
)

// Allows reports whether the role grants the permission. Admin implies everything;
// operator implies read and write; viewer only reads.
func (r Role) Allows(p Permission) bool {
	switch r {
	case RoleAdmin:
		return true
	case RoleOperator:
		return p == PermRead || p == PermWrite
	case RoleViewer:
		return p == PermRead
	default:
		return false
	}
}

// User is one account. The password hash never leaves this package except on disk.
type User struct {
	Username     string    `json:"username"`
	FullName     string    `json:"full_name,omitempty"`
	Email        string    `json:"email,omitempty"`
	Organization string    `json:"organization,omitempty"`
	PasswordHash string    `json:"password_hash"`
	Role         Role      `json:"role"`
	Disabled     bool      `json:"disabled,omitempty"`
	SessionEpoch int       `json:"session_epoch,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// PublicUser is what the API and the UI may see.
type PublicUser struct {
	Username     string    `json:"username"`
	FullName     string    `json:"full_name,omitempty"`
	Email        string    `json:"email,omitempty"`
	Organization string    `json:"organization,omitempty"`
	Role         Role      `json:"role"`
	Disabled     bool      `json:"disabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (u User) public() PublicUser {
	return PublicUser{Username: u.Username, FullName: u.FullName, Email: u.Email,
		Organization: u.Organization, Role: u.Role, Disabled: u.Disabled,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
}

// SessionRecord is a server-side session registry entry. The raw session id is
// never stored: only its SHA-256 digest, so a leaked auth file cannot be used
// to forge a cookie that resolves to a live session.
type SessionRecord struct {
	IDHash         string    `json:"id_hash"`
	Username       string    `json:"username"`
	IssuedAt       time.Time `json:"issued_at"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	IdleTTLSeconds int64     `json:"idle_ttl_seconds,omitempty"`
}

// SessionInfo is the public view of a live session for the owning account.
type SessionInfo struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	IssuedAt   time.Time `json:"issued_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Credentials is the on-disk document.
//
// Version 1 held a single Username/PasswordHash. Those fields are still read so an existing
// deployment migrates instead of losing its login; they are never written again.
type Credentials struct {
	Version      int             `json:"version,omitempty"`
	SessionKey   string          `json:"session_key"`
	Users        []User          `json:"users,omitempty"`
	Sessions     []SessionRecord `json:"sessions,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at,omitempty"`
	Username     string          `json:"username,omitempty"`      // v1 only
	PasswordHash string          `json:"password_hash,omitempty"` // v1 only
}

// Session is a verified cookie payload.
type Session struct {
	Username  string
	SessionID string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Role      Role
}

// Store holds the accounts plus the signing key.
type Store struct {
	mu         sync.RWMutex
	path       string
	key        []byte
	users      map[string]User
	sessions   map[string]SessionRecord
	order      []string
	insecurePF os.FileMode
	legacy     bool
}

// DefaultPath returns the credential path: $CLANKER_GUARD_AUTH_FILE when set,
// otherwise <user config dir>/clanker-guard/auth.json.
func DefaultPath() string {
	if p := strings.TrimSpace(os.Getenv("CLANKER_GUARD_AUTH_FILE")); p != "" {
		return p
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "clanker-guard", "auth.json")
	}
	return filepath.Join(".", ".clanker-auth.json")
}

// Load reads the credential file, migrating a single-credential file to the user table.
func Load(path string) (*Store, error) {
	if path == "" {
		path = DefaultPath()
	}
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotConfigured
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	// Credential files are owner-only. Fail closed instead of starting with a
	// world-readable session key and password hashes.
	if err := securefile.Check0600(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- auth file path is the configured credential location
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var doc Credentials
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	key, err := base64.RawURLEncoding.DecodeString(doc.SessionKey)
	if err != nil || len(key) < 32 {
		return nil, fmt.Errorf("%s has a missing or too-short session_key", path)
	}
	st := &Store{path: path, key: key, users: map[string]User{}, sessions: map[string]SessionRecord{}}
	if len(doc.Users) > 0 {
		for _, u := range doc.Users {
			if _, err := bcrypt.Cost([]byte(u.PasswordHash)); err != nil {
				return nil, fmt.Errorf("%s has an unusable password hash for %q", path, u.Username)
			}
			role, err := ParseRole(string(u.Role))
			if err != nil {
				// An unknown role in the file is a downgrade, not a lockout.
				role = RoleViewer
			}
			u.Role = role
			st.users[strings.ToLower(u.Username)] = u
			st.order = append(st.order, strings.ToLower(u.Username))
		}
	} else {
		// Version 1: one credential. Keep it working as the administrator.
		if strings.TrimSpace(doc.Username) == "" || doc.PasswordHash == "" {
			return nil, fmt.Errorf("%s is missing username or password_hash", path)
		}
		if _, err := bcrypt.Cost([]byte(doc.PasswordHash)); err != nil {
			return nil, fmt.Errorf("%s has an unusable password_hash: %w", path, err)
		}
		now := time.Now().UTC()
		u := User{Username: doc.Username, PasswordHash: doc.PasswordHash, Role: RoleAdmin,
			CreatedAt: now, UpdatedAt: now}
		st.users[strings.ToLower(u.Username)] = u
		st.order = []string{strings.ToLower(u.Username)}
		st.legacy = true
	}
	for _, rec := range doc.Sessions {
		if rec.IDHash == "" || strings.TrimSpace(rec.Username) == "" {
			continue
		}
		st.sessions[rec.IDHash] = rec
	}
	if st.legacy {
		// Write the migrated shape immediately: leaving it in the old form keeps a second
		// code path alive for no reason, and the next role change would need it.
		if err := st.persistLocked(); err != nil {
			return nil, fmt.Errorf("migrate %s to version %d: %w", path, fileVersion, err)
		}
	}
	return st, nil
}

// persistLocked writes the current accounts and sessions atomically with
// 0600. The caller must hold s.mu for writing.
func (s *Store) persistLocked() error {
	doc := Credentials{
		Version:    fileVersion,
		SessionKey: base64.RawURLEncoding.EncodeToString(s.key),
		UpdatedAt:  time.Now().UTC(),
		Users:      make([]User, 0, len(s.users)),
		Sessions:   make([]SessionRecord, 0, len(s.sessions)),
	}
	for _, key := range s.order {
		if u, ok := s.users[key]; ok {
			doc.Users = append(doc.Users, u)
		}
	}
	if len(doc.Users) == 0 {
		return errors.New("refusing to write a credential file with no users")
	}
	for _, rec := range s.sessions {
		doc.Sessions = append(doc.Sessions, rec)
	}
	sort.Slice(doc.Sessions, func(i, j int) bool {
		if doc.Sessions[i].Username != doc.Sessions[j].Username {
			return doc.Sessions[i].Username < doc.Sessions[j].Username
		}
		if !doc.Sessions[i].IssuedAt.Equal(doc.Sessions[j].IssuedAt) {
			return doc.Sessions[i].IssuedAt.Before(doc.Sessions[j].IssuedAt)
		}
		return doc.Sessions[i].IDHash < doc.Sessions[j].IDHash
	})
	encoded, err := json.MarshalIndent(doc, "", "  ") // #nosec G117 -- credential document is deliberately written to a 0600 auth file; never returned by the API
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return writeFile0600(s.path, encoded)
}

// Path is where the credential was loaded from.
func (s *Store) Path() string { return s.path }

// Username is the first account name, for callers that still assume one user.
func (s *Store) Username() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, key := range s.order {
		if u, ok := s.users[key]; ok {
			return u.Username
		}
	}
	return ""
}

// UpdatedAt is when any account last changed.
func (s *Store) UpdatedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var newest time.Time
	for _, u := range s.users {
		if u.UpdatedAt.After(newest) {
			newest = u.UpdatedAt
		}
	}
	return newest
}

// InsecurePerms reports the file mode when the credential file is readable by
// group or others, so the server and CLI can warn instead of staying silent.
func (s *Store) InsecurePerms() (os.FileMode, bool) { return s.insecurePF, s.insecurePF != 0 }

// Users lists accounts in creation order, without password hashes.
func (s *Store) Users() []PublicUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PublicUser, 0, len(s.users))
	for _, key := range s.order {
		if u, ok := s.users[key]; ok {
			out = append(out, u.public())
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return roleRank(out[i].Role) > roleRank(out[j].Role)
		}
		return out[i].Username < out[j].Username
	})
	return out
}

func roleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	default:
		return 1
	}
}

// Verify checks a username/password pair. It returns the account so the caller can use the
// role and the session epoch. A disabled account is refused, and a wrong username costs the
// same bcrypt work as a wrong password.
func (s *Store) Verify(username, password string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[strings.ToLower(strings.TrimSpace(username))]
	if !ok {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
		return User{}, false
	}
	if len(password) > MaxPasswordBytes {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password[:MaxPasswordBytes]))
		return User{}, false
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return User{}, false
	}
	if u.Disabled {
		return User{}, false
	}
	return u, true
}

// Role returns the account's current role, or "" when the account is gone or disabled.
// Reading it per request is what makes a demotion immediate.
func (s *Store) Role(username string) Role {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[strings.ToLower(strings.TrimSpace(username))]
	if !ok || u.Disabled {
		return ""
	}
	return u.Role
}

// Epoch returns the account's session epoch, which invalidates old cookies when it changes.
func (s *Store) Epoch(username string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[strings.ToLower(strings.TrimSpace(username))]
	if !ok {
		return -1
	}
	return u.SessionEpoch
}

// AddUser creates an account.
func (s *Store) AddUser(username, password string, role Role) (PublicUser, error) {
	return s.AddUserProfile(username, password, role, "", "", "")
}

// AddUserProfile creates an account and stores optional profile information in
// the same atomic write, so a bootstrap/API create never leaves a half-filled
// profile behind.
func (s *Store) AddUserProfile(username, password string, role Role, fullName, email, organization string) (PublicUser, error) {
	fullName, email, organization, err := normalizeProfile(fullName, email, organization)
	if err != nil {
		return PublicUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	if err := ValidateCredentials(username, password); err != nil {
		return PublicUser{}, err
	}
	if _, err := ParseRole(string(role)); err != nil {
		return PublicUser{}, err
	}
	if len(s.users) >= MaxUsers {
		return PublicUser{}, fmt.Errorf("at most %d accounts are supported", MaxUsers)
	}
	key := strings.ToLower(username)
	if _, exists := s.users[key]; exists {
		return PublicUser{}, ErrUserExists
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return PublicUser{}, fmt.Errorf("hash password: %w", err)
	}
	now := time.Now().UTC()
	u := User{Username: username, FullName: fullName, Email: email, Organization: organization,
		PasswordHash: string(hash), Role: role, CreatedAt: now, UpdatedAt: now}
	s.users[key] = u
	s.order = append(s.order, key)
	if err := s.persistLocked(); err != nil {
		delete(s.users, key)
		s.order = s.order[:len(s.order)-1]
		return PublicUser{}, err
	}
	return u.public(), nil
}

// PublicUserFor looks up one account without exposing its password hash.
func (s *Store) PublicUserFor(username string) (PublicUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[strings.ToLower(strings.TrimSpace(username))]
	if !ok {
		return PublicUser{}, ErrUserMissing
	}
	return u.public(), nil
}

// UpdateProfile replaces the optional personal fields of an account. Username,
// role and password are deliberately not editable here: those are governance
// operations with their own audit events and safeguards.
func (s *Store) UpdateProfile(username, fullName, email, organization string) (PublicUser, error) {
	fullName, email, organization, err := normalizeProfile(fullName, email, organization)
	if err != nil {
		return PublicUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(username))
	u, ok := s.users[key]
	if !ok {
		return PublicUser{}, ErrUserMissing
	}
	prev := u
	u.FullName = fullName
	u.Email = email
	u.Organization = organization
	u.UpdatedAt = time.Now().UTC()
	s.users[key] = u
	if err := s.persistLocked(); err != nil {
		s.users[key] = prev
		return PublicUser{}, err
	}
	return u.public(), nil
}

// normalizeProfile trims and validates the optional profile fields. An empty
// value is allowed (older accounts have no profile yet); a malformed email is
// rejected instead of being stored and shown as broken contact information.
func normalizeProfile(fullName, email, organization string) (string, string, string, error) {
	fullName = strings.TrimSpace(fullName)
	email = strings.TrimSpace(email)
	organization = strings.TrimSpace(organization)
	if err := validateProfileText(fullName, MaxFullNameLength, "full name"); err != nil {
		return "", "", "", err
	}
	if err := validateProfileText(organization, MaxOrganizationLength, "organization"); err != nil {
		return "", "", "", err
	}
	if email != "" {
		if len(email) > MaxEmailLength || !utf8.ValidString(email) {
			return "", "", "", fmt.Errorf("%w: email address is too long or invalid", ErrInvalidProfile)
		}
		for _, r := range email {
			if r < 0x20 || r == 0x7f {
				return "", "", "", fmt.Errorf("%w: email address must not contain control characters", ErrInvalidProfile)
			}
		}
		addr, err := mail.ParseAddress(email)
		if err != nil || addr.Address != email {
			return "", "", "", fmt.Errorf("%w: enter a valid email address", ErrInvalidProfile)
		}
	}
	return fullName, email, organization, nil
}

func validateProfileText(value string, max int, label string) error {
	if len(value) > max {
		return fmt.Errorf("%w: %s must be at most %d characters", ErrInvalidProfile, label, max)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s must be valid UTF-8", ErrInvalidProfile, label)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %s must not contain control characters", ErrInvalidProfile, label)
		}
	}
	return nil
}

// SetPassword changes one account's password and invalidates that account's sessions only.
func (s *Store) SetPassword(username, password string) (PublicUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(username))
	u, ok := s.users[key]
	if !ok {
		return PublicUser{}, ErrUserMissing
	}
	if err := ValidateCredentials(u.Username, password); err != nil {
		return PublicUser{}, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return PublicUser{}, err
	}
	prev := u
	u.PasswordHash = string(hash)
	u.SessionEpoch++
	u.UpdatedAt = time.Now().UTC()
	s.users[key] = u
	removed := s.removeSessionsForUserLocked(key)
	if err := s.persistLocked(); err != nil {
		s.users[key] = prev
		s.restoreSessionsLocked(removed)
		return PublicUser{}, err
	}
	return u.public(), nil
}

// SetRole changes an account's role. The last active admin cannot be demoted: that is the
// difference between a permission change and locking the organisation out of its own tool.
func (s *Store) SetRole(username string, role Role) (PublicUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(username))
	u, ok := s.users[key]
	if !ok {
		return PublicUser{}, ErrUserMissing
	}
	if _, err := ParseRole(string(role)); err != nil {
		return PublicUser{}, err
	}
	if u.Role == RoleAdmin && role != RoleAdmin && s.activeAdmins() <= 1 {
		return PublicUser{}, ErrLastAdmin
	}
	u.Role = role
	u.UpdatedAt = time.Now().UTC()
	s.users[key] = u
	if err := s.persistLocked(); err != nil {
		return PublicUser{}, err
	}
	return u.public(), nil
}

// SetDisabled disables or re-enables an account. Disabling bumps the session epoch, so the
// account's existing cookies stop working at once.
func (s *Store) SetDisabled(username string, disabled bool) (PublicUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(username))
	u, ok := s.users[key]
	if !ok {
		return PublicUser{}, ErrUserMissing
	}
	if disabled && u.Role == RoleAdmin && s.activeAdmins() <= 1 {
		return PublicUser{}, ErrLastAdmin
	}
	prev := u
	u.Disabled = disabled
	var removed []SessionRecord
	if disabled {
		u.SessionEpoch++
		removed = s.removeSessionsForUserLocked(key)
	}
	u.UpdatedAt = time.Now().UTC()
	s.users[key] = u
	if err := s.persistLocked(); err != nil {
		s.users[key] = prev
		s.restoreSessionsLocked(removed)
		return PublicUser{}, err
	}
	return u.public(), nil
}

// DeleteUser removes an account, refusing when it would leave no administrator.
func (s *Store) DeleteUser(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(username))
	u, ok := s.users[key]
	if !ok {
		return ErrUserMissing
	}
	if u.Role == RoleAdmin && s.activeAdmins() <= 1 {
		return ErrLastAdmin
	}
	delete(s.users, key)
	trimmed := s.order[:0]
	for _, k := range s.order {
		if k != key {
			trimmed = append(trimmed, k)
		}
	}
	s.order = trimmed
	removed := s.removeSessionsForUserLocked(key)
	if err := s.persistLocked(); err != nil {
		s.users[key] = u
		s.order = append(s.order, key)
		s.restoreSessionsLocked(removed)
		return err
	}
	return nil
}

func (s *Store) removeSessionsForUserLocked(usernameKey string) []SessionRecord {
	var removed []SessionRecord
	for id, rec := range s.sessions {
		if strings.EqualFold(rec.Username, usernameKey) {
			removed = append(removed, rec)
			delete(s.sessions, id)
		}
	}
	return removed
}

func (s *Store) restoreSessionsLocked(records []SessionRecord) {
	for _, rec := range records {
		s.sessions[rec.IDHash] = rec
	}
}

func (s *Store) activeAdmins() int {
	n := 0
	for _, u := range s.users {
		if u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// ValidateCredentials enforces the rules shared by the CLI, the store and the API.
func ValidateCredentials(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username must not be empty")
	}
	if len(username) > MaxUsernameLength {
		return fmt.Errorf("username must be at most %d characters", MaxUsernameLength)
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			return errors.New("username must not contain control characters")
		}
	}
	if len(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordBytes)
	}
	if strings.TrimSpace(password) == "" {
		return errors.New("password must not be only whitespace")
	}
	return nil
}

// Remove deletes the credential file. It is not an error when nothing exists.
func Remove(path string) error {
	if path == "" {
		path = DefaultPath()
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Write creates or updates the administrator account named username, creating the file if
// needed. This is the CLI path (`clanker vuln auth set-password`) and the bootstrap: a fresh
// file gets exactly one admin.
func Write(path, username, password string) (*Store, error) {
	if path == "" {
		path = DefaultPath()
	}
	username = strings.TrimSpace(username)
	if err := ValidateCredentials(username, password); err != nil {
		return nil, err
	}
	if st, err := Load(path); err == nil {
		if _, ok := st.users[strings.ToLower(username)]; ok {
			if _, err := st.SetPassword(username, password); err != nil {
				return nil, err
			}
			return st, nil
		}
		if _, err := st.AddUser(username, password, RoleAdmin); err != nil {
			return nil, err
		}
		return st, nil
	} else if !errors.Is(err, ErrNotConfigured) {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate session key: %w", err)
	}
	now := time.Now().UTC()
	st := &Store{
		path: path, key: key,
		users: map[string]User{strings.ToLower(username): {
			Username: username, PasswordHash: string(hash), Role: RoleAdmin,
			CreatedAt: now, UpdatedAt: now,
		}},
		sessions: map[string]SessionRecord{},
		order:    []string{strings.ToLower(username)},
	}
	if err := st.persistLocked(); err != nil {
		return nil, err
	}
	return st, nil
}

type sessionPayload struct {
	Sub string `json:"sub"`
	SID string `json:"sid"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Epo int    `json:"epo,omitempty"`
}

// SignSessionFor returns a cookie value for one account and its expiry. It is
// kept for callers/tests that do not configure a separate idle timeout.
func (s *Store) SignSessionFor(username string, now time.Time, ttl time.Duration) (string, time.Time, error) {
	return s.SignSessionTTL(username, now, ttl, ttl)
}

// SignSessionTTL signs a cookie and records the session server-side with both
// an absolute lifetime and an inactivity timeout.
func (s *Store) SignSessionTTL(username string, now time.Time, ttl, idleTTL time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	if idleTTL <= 0 {
		idleTTL = ttl
	}
	if idleTTL > ttl {
		idleTTL = ttl
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[strings.ToLower(strings.TrimSpace(username))]
	if !ok {
		return "", time.Time{}, ErrUserMissing
	}
	sid := make([]byte, 16)
	if _, err := rand.Read(sid); err != nil {
		return "", time.Time{}, fmt.Errorf("generate session id: %w", err)
	}
	sidText := base64.RawURLEncoding.EncodeToString(sid)
	expires := now.Add(ttl).UTC()
	payload, err := json.Marshal(sessionPayload{
		Sub: u.Username,
		SID: sidText,
		Iat: now.UTC().Unix(),
		Exp: expires.Unix(),
		Epo: u.SessionEpoch,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	record := SessionRecord{
		IDHash:         hashSessionID(sidText),
		Username:       u.Username,
		IssuedAt:       now.UTC(),
		LastSeenAt:     now.UTC(),
		ExpiresAt:      expires,
		IdleTTLSeconds: int64(idleTTL / time.Second),
	}
	if record.IdleTTLSeconds <= 0 {
		record.IdleTTLSeconds = 1
	}
	s.pruneSessionsLocked(now)
	s.sessions[record.IDHash] = record
	if err := s.persistLocked(); err != nil {
		delete(s.sessions, record.IDHash)
		return "", time.Time{}, err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	mac := base64.RawURLEncoding.EncodeToString(s.mac(body))
	return sessionVersion + "." + body + "." + mac, expires, nil
}

// SignSession is SignSessionFor for the first account, kept for older callers.
func (s *Store) SignSession(now time.Time, ttl time.Duration) (string, time.Time, error) {
	return s.SignSessionFor(s.Username(), now, ttl)
}

func hashSessionID(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func sessionFingerprint(idHash string) string {
	if len(idHash) > 16 {
		return idHash[:16]
	}
	return idHash
}

func (s *Store) sessionIdle(rec SessionRecord) time.Duration {
	idle := time.Duration(rec.IdleTTLSeconds) * time.Second
	if idle <= 0 {
		idle = rec.ExpiresAt.Sub(rec.IssuedAt)
	}
	if idle <= 0 {
		idle = DefaultSessionIdleTTL
	}
	return idle
}

func (s *Store) pruneSessionsLocked(now time.Time) {
	for id, rec := range s.sessions {
		if !now.Before(rec.ExpiresAt) {
			delete(s.sessions, id)
			continue
		}
		last := rec.LastSeenAt
		if last.IsZero() {
			last = rec.IssuedAt
		}
		if !last.IsZero() && now.After(last.Add(s.sessionIdle(rec))) {
			delete(s.sessions, id)
		}
	}
}

func (s *Store) parseSessionPayload(value string) (sessionPayload, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || parts[0] != sessionVersion {
		return sessionPayload{}, ErrInvalidSession
	}
	body := parts[1]
	got, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return sessionPayload{}, ErrInvalidSession
	}
	// The signature is checked before the payload is parsed: unsigned input is
	// never deserialised.
	if !hmac.Equal(got, s.mac(body)) {
		return sessionPayload{}, ErrInvalidSession
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return sessionPayload{}, ErrInvalidSession
	}
	var p sessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return sessionPayload{}, ErrInvalidSession
	}
	if p.Sub == "" || p.SID == "" || p.Exp <= 0 {
		return sessionPayload{}, ErrInvalidSession
	}
	return p, nil
}

// Session verifies a cookie value, requires a live server-side session record,
// and enforces both absolute and idle expiry. Every request refreshes the
// record's last-seen time.
func (s *Store) Session(value string, now time.Time) (Session, error) {
	p, err := s.parseSessionPayload(value)
	if err != nil {
		return Session{}, err
	}
	if p.Exp <= now.UTC().Unix() {
		return Session{}, ErrInvalidSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idHash := hashSessionID(p.SID)
	rec, ok := s.sessions[idHash]
	if !ok {
		return Session{}, ErrInvalidSession
	}
	if !now.Before(rec.ExpiresAt) {
		delete(s.sessions, idHash)
		_ = s.persistLocked()
		return Session{}, ErrInvalidSession
	}
	last := rec.LastSeenAt
	if last.IsZero() {
		last = rec.IssuedAt
	}
	if last.IsZero() || now.After(last.Add(s.sessionIdle(rec))) {
		delete(s.sessions, idHash)
		_ = s.persistLocked()
		return Session{}, ErrInvalidSession
	}
	// A disabled account, a deleted account or a changed password ends the session here:
	// the epoch is compared against the account's current value, not the one in the cookie.
	u, ok := s.users[strings.ToLower(rec.Username)]
	if !ok || u.Disabled || u.SessionEpoch != p.Epo || !strings.EqualFold(u.Username, p.Sub) {
		delete(s.sessions, idHash)
		_ = s.persistLocked()
		return Session{}, ErrInvalidSession
	}
	rec.LastSeenAt = now.UTC()
	s.sessions[idHash] = rec
	_ = s.persistLocked()
	return Session{
		Username:  u.Username,
		SessionID: sessionFingerprint(idHash),
		IssuedAt:  rec.IssuedAt.UTC(),
		ExpiresAt: rec.ExpiresAt.UTC(),
		Role:      u.Role,
	}, nil
}

// RevokeSession removes one server-side session record by its cookie value.
// Invalid or already-revoked cookies are a no-op.
func (s *Store) RevokeSession(value string, now time.Time) (bool, error) {
	p, err := s.parseSessionPayload(value)
	if err != nil {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idHash := hashSessionID(p.SID)
	if _, ok := s.sessions[idHash]; !ok {
		return false, nil
	}
	delete(s.sessions, idHash)
	if err := s.persistLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// RevokeAllSessions removes every live session for an account and returns the
// number of revoked sessions.
func (s *Store) RevokeAllSessions(username string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := s.removeSessionsForUserLocked(strings.TrimSpace(username))
	if len(removed) == 0 {
		return 0, nil
	}
	if err := s.persistLocked(); err != nil {
		s.restoreSessionsLocked(removed)
		return 0, err
	}
	return len(removed), nil
}

// RevokeOtherSessions ends every live session for username except the one
// identified by currentSessionID (the public fingerprint returned by Session),
// so a user can keep the browser they are using while signing out other
// devices. An empty currentSessionID revokes every session for the account.
func (s *Store) RevokeOtherSessions(username, currentSessionID string, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneSessionsLocked(now)
	key := strings.ToLower(strings.TrimSpace(username))
	var removed []SessionRecord
	for id, rec := range s.sessions {
		if !strings.EqualFold(rec.Username, key) {
			continue
		}
		if currentSessionID != "" && sessionFingerprint(id) == currentSessionID {
			continue
		}
		removed = append(removed, rec)
		delete(s.sessions, id)
	}
	if len(removed) == 0 {
		return 0, nil
	}
	if err := s.persistLocked(); err != nil {
		s.restoreSessionsLocked(removed)
		return 0, err
	}
	return len(removed), nil
}

// SessionsFor lists active sessions for one account. If username is empty it
// lists active sessions for every account (used by administrators).
func (s *Store) SessionsFor(username string, now time.Time) []SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneSessionsLocked(now)
	var out []SessionInfo
	for id, rec := range s.sessions {
		if username != "" && !strings.EqualFold(rec.Username, strings.TrimSpace(username)) {
			continue
		}
		out = append(out, SessionInfo{
			ID:         sessionFingerprint(id),
			Username:   rec.Username,
			IssuedAt:   rec.IssuedAt.UTC(),
			LastSeenAt: rec.LastSeenAt.UTC(),
			ExpiresAt:  rec.ExpiresAt.UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeenAt.Equal(out[j].LastSeenAt) {
			return out[i].LastSeenAt.After(out[j].LastSeenAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) mac(body string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(sessionVersion + "." + body))
	return m.Sum(nil)
}

// writeFile0600 writes atomically: a partially written credential file would
// lock the operator out of their own dashboard.
func writeFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".auth-*.json")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("set permissions on %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// constantTimeEqual is used by tests and by callers comparing short identifiers.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

var _ = constantTimeEqual

// String names the permission for a log line.
func (p Permission) String() string {
	switch p {
	case PermRead:
		return "read"
	case PermWrite:
		return "write"
	case PermAdmin:
		return "administer"
	default:
		return "unknown"
	}
}

// Verb is the human half of the refusal message.
func (p Permission) Verb() string {
	switch p {
	case PermRead:
		return "read"
	case PermWrite:
		return "change"
	case PermAdmin:
		return "administer"
	default:
		return "use"
	}
}
