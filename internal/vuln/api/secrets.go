package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/bgdnvk/clanker/internal/secretbox"
	"github.com/bgdnvk/clanker/internal/vuln/outbound"
)

const webhookSecretSetting = "notify.webhook_secret"

// secretKeyPath resolves where the settings encryption key lives. The key must
// not sit beside the cache database: CLANKER_GUARD_SECRET_KEY (env) wins, then
// an explicit option, then the server config directory (/config in the
// container), then the per-user config directory. The cache directory is only
// a last-resort fallback for minimal single-directory dev setups.
func secretKeyPath(opts Options) string {
	if p := strings.TrimSpace(opts.SecretKeyPath); p != "" {
		return p
	}
	if dir := strings.TrimSpace(os.Getenv("CLANKER_GUARD_CONFIG_DIR")); dir != "" {
		return filepath.Join(dir, "secrets.key")
	}
	for _, candidate := range []string{opts.AuthPath, opts.GitLabPath, opts.GitHubPath} {
		if candidate = strings.TrimSpace(candidate); candidate != "" {
			return filepath.Join(filepath.Dir(candidate), "secrets.key")
		}
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "clanker-guard", "secrets.key")
	}
	return filepath.Join(filepath.Dir(opts.CachePath), "secrets.key")
}

func (s *Server) sealSecret(name, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if s.secrets == nil {
		return "", errors.New("secret encryption is not initialised")
	}
	return s.secrets.Seal(name, plaintext)
}

// revealSecret decrypts an encrypted setting or passes through legacy plaintext.
// Corruption is logged (never the value) and treated as absent so the server
// fails closed instead of using an unreadable secret.
func (s *Server) revealSecret(name, stored string) string {
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return ""
	}
	if s.secrets == nil {
		return stored
	}
	plain, err := s.secrets.Open(name, stored)
	if err != nil {
		s.log.Warn("stored secret could not be decrypted", "setting", name, "err", err)
		return ""
	}
	return strings.TrimSpace(plain)
}

// migrateStoredSecrets upgrades legacy plaintext NVD API key / webhook secret
// rows in place at startup. Values are never logged.
func (s *Server) migrateStoredSecrets() {
	if s.secrets == nil || s.store == nil {
		return
	}
	ctx := context.Background()
	vals, err := s.store.Settings(ctx)
	if err != nil {
		s.log.Warn("read settings for secret migration", "err", err)
		return
	}
	updates := map[string]string{}
	for _, key := range []string{nvdKeySetting, webhookSecretSetting} {
		raw := strings.TrimSpace(vals[key])
		if raw == "" || secretbox.Encrypted(raw) {
			continue
		}
		enc, serr := s.sealSecret(key, raw)
		if serr != nil {
			s.log.Warn("encrypt legacy setting failed", "setting", key, "err", serr)
			continue
		}
		updates[key] = enc
	}
	if len(updates) == 0 {
		return
	}
	if err := s.store.SetSettings(ctx, updates); err != nil {
		s.log.Warn("persist encrypted settings failed", "err", err)
		return
	}
	s.log.Info("encrypted legacy plaintext settings secrets", "count", len(updates))
}

// validateWebhookURL checks the URL before it is saved. Hostname resolution is
// repeated with IP pinning when the notification is actually sent.
func validateWebhookURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("the notification webhook is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("the notification webhook must be an http(s) URL")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("the notification webhook must include a host")
	}
	if u.User != nil {
		return errors.New("the notification webhook must not embed credentials")
	}
	host := u.Hostname()
	if u.Scheme == "http" && !outbound.IsLoopback(host) {
		return errors.New("the notification webhook must use HTTPS (plain HTTP is only allowed for loopback)")
	}
	if ip := net.ParseIP(host); ip != nil {
		if _, err := outbound.ValidateAndResolve(context.Background(), raw, webhookPolicy()); err != nil {
			return fmt.Errorf("the notification webhook destination is refused: %v", err)
		}
	}
	return nil
}
