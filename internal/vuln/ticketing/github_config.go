package ticketing

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultGitHubAPIURL is the public GitHub REST API origin.
const DefaultGitHubAPIURL = "https://api.github.com"

// GitHubSettings is the GitHub Issues integration configuration. It lives in
// its own 0600 file beside the GitLab file; tokens are never stored in settings.
type GitHubSettings struct {
	Enabled           bool       `json:"enabled"`
	URL               string     `json:"url,omitempty"`
	Token             string     `json:"token,omitempty"`
	Repository        string     `json:"repository,omitempty"`
	Labels            []string   `json:"labels,omitempty"`
	Assignee          string     `json:"assignee,omitempty"`
	TimeoutSeconds    int        `json:"timeout_seconds,omitempty"`
	AllowInsecureHTTP bool       `json:"allow_insecure_http,omitempty"`
	VerifiedAt        *time.Time `json:"verified_at,omitempty"`
	VerifyOK          bool       `json:"verify_ok,omitempty"`
	VerifyDetail      string     `json:"verify_detail,omitempty"`
}

// DefaultGitHubConfigPath mirrors the GitLab credential-file convention.
func DefaultGitHubConfigPath() string {
	if p := strings.TrimSpace(os.Getenv("CLANKER_GUARD_GITHUB_FILE")); p != "" {
		return p
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "clanker-guard", "github.json")
	}
	return filepath.Join(".", ".clanker-github.json")
}

// LoadGitHub reads the GitHub configuration. A missing file means "not configured".
func LoadGitHub(path string) (GitHubSettings, error) {
	var s GitHubSettings
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured GitHub credential file path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return s, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("GitHub configuration at %s is not valid JSON: %w", path, err)
	}
	return s, nil
}

// SaveGitHub writes the configuration atomically with 0600 permissions.
func SaveGitHub(path string, s GitHubSettings) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- temp file beside the operator-configured GitHub credential path
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// WithGitHubEnv overlays deployment environment variables over the file.
func WithGitHubEnv(s GitHubSettings, getenv func(string) string) GitHubSettings {
	if getenv == nil {
		return s
	}
	if v := strings.TrimSpace(getenv("GITHUB_ENABLED")); v != "" {
		s.Enabled = v == "true" || v == "1" || v == "yes"
	}
	if v := strings.TrimSpace(getenv("GITHUB_URL")); v != "" {
		s.URL = v
	} else if v := strings.TrimSpace(getenv("GITHUB_API_URL")); v != "" {
		s.URL = v
	}
	if v := strings.TrimSpace(getenv("GITHUB_TOKEN")); v != "" {
		s.Token = v
	}
	if v := strings.TrimSpace(getenv("GITHUB_REPOSITORY")); v != "" {
		s.Repository = v
	}
	if v := strings.TrimSpace(getenv("GITHUB_LABELS")); v != "" {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				s.Labels = append(s.Labels, p)
			}
		}
	}
	if v := strings.TrimSpace(getenv("GITHUB_ASSIGNEE")); v != "" {
		s.Assignee = strings.TrimPrefix(v, "@")
	}
	if v := strings.TrimSpace(getenv("GITHUB_TIMEOUT_SECONDS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.TimeoutSeconds = n
		}
	}
	if v := strings.TrimSpace(getenv("GITHUB_ALLOW_INSECURE_HTTP")); v != "" {
		s.AllowInsecureHTTP = v == "true" || v == "1" || v == "yes"
	}
	return s
}

// GitHubTokenFromEnv reports whether the env supplied the token.
func GitHubTokenFromEnv(getenv func(string) string) bool {
	if getenv == nil {
		return false
	}
	return strings.TrimSpace(getenv("GITHUB_TOKEN")) != ""
}

func (s GitHubSettings) baseURL() string {
	if u := strings.TrimSpace(s.URL); u != "" {
		return u
	}
	return DefaultGitHubAPIURL
}

// ClientConfig converts settings to what the GitHub client needs.
func (s GitHubSettings) ClientConfig() GitHubConfig {
	return GitHubConfig{
		BaseURL: s.baseURL(), Token: s.Token, Timeout: s.Timeout(),
		AllowInsecureHTTP: s.AllowInsecureHTTP,
	}
}

// Timeout is the request timeout (default 15s, capped at 60s).
func (s GitHubSettings) Timeout() time.Duration {
	if s.TimeoutSeconds <= 0 {
		return DefaultTimeout
	}
	if s.TimeoutSeconds > 60 {
		return time.Minute
	}
	return time.Duration(s.TimeoutSeconds) * time.Second
}

// Usable reports whether issues can be created.
func (s GitHubSettings) Usable() bool {
	return s.Enabled && s.Token != "" && strings.TrimSpace(s.Repository) != ""
}
