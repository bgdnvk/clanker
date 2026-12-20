// Package secretbox encrypts long-lived secrets stored in the settings table.
//
// The key comes from CLANKER_GUARD_SECRET_KEY (base64 of 32 bytes) when set,
// otherwise from an owner-only key file in the configuration directory (not the
// data directory). Existing plaintext values remain readable for backward
// compatibility and are re-encrypted on startup or next save.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bgdnvk/clanker/internal/securefile"
)

const prefix = "enc:v1:"

// Box holds the 32-byte AES key used for settings secrets.
type Box struct {
	key []byte
}

// LoadOrCreate loads the key from CLANKER_GUARD_SECRET_KEY or the given key
// file. When neither exists, it generates a new 32-byte key and writes it with
// mode 0600. A key file with overly open permissions fails closed.
func LoadOrCreate(keyPath string) (*Box, error) {
	if env := strings.TrimSpace(os.Getenv("CLANKER_GUARD_SECRET_KEY")); env != "" {
		raw, err := decodeKey(env)
		if err != nil {
			return nil, fmt.Errorf("CLANKER_GUARD_SECRET_KEY: %w", err)
		}
		return &Box{key: raw}, nil
	}
	if strings.TrimSpace(keyPath) == "" {
		return nil, errors.New("secret key path is empty")
	}
	if err := securefile.Check0600(keyPath); err != nil {
		return nil, fmt.Errorf("secret key file: %w", err)
	}
	raw, err := os.ReadFile(keyPath) // #nosec G304 -- key path is the operator-configured server config path
	if err == nil {
		if len(raw) < 32 {
			return nil, fmt.Errorf("secret key file %s is shorter than 32 bytes", keyPath)
		}
		return &Box{key: raw[:32]}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read secret key: %w", err)
	}
	raw = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, fmt.Errorf("generate secret key: %w", err)
	}
	if err := securefile.WriteFile0600(keyPath, raw); err != nil {
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	return &Box{key: raw}, nil
}

func decodeKey(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, dec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if raw, err := dec.DecodeString(value); err == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	if raw, err := hex.DecodeString(value); err == nil && len(raw) == 32 {
		return raw, nil
	}
	return nil, errors.New("must be base64 (or hex) of exactly 32 bytes")
}

// Seal encrypts plaintext with AAD binding it to its setting name.
func (b *Box) Seal(name, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if strings.HasPrefix(plaintext, prefix) {
		return plaintext, nil
	}
	if b == nil || len(b.key) != 32 {
		return "", errors.New("secret encryption key is not initialised")
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), []byte("clanker-guard:"+name))
	return prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open decrypts a stored secret. Legacy plaintext (no enc:v1: prefix) is
// returned as-is so existing databases keep working during migration.
func (b *Box) Open(name, stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, prefix) {
		return stored, nil
	}
	if b == nil || len(b.key) != 32 {
		return "", errors.New("secret encryption key is not initialised")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, prefix))
	if err != nil {
		return "", fmt.Errorf("stored secret is corrupt: %w", err)
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("stored secret is truncated")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte("clanker-guard:"+name))
	if err != nil {
		return "", fmt.Errorf("stored secret cannot be decrypted (wrong secret key?): %w", err)
	}
	return string(plain), nil
}

// MAC computes a domain-separated HMAC-SHA256 with the server's secret key.
func (b *Box) MAC(name string, data []byte) (string, error) {
	if b == nil || len(b.key) != 32 {
		return "", errors.New("secret encryption key is not initialised")
	}
	mac := hmac.New(sha256.New, b.key)
	mac.Write([]byte("clanker-guard:" + name + "\x00"))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// Encrypted reports whether the stored value carries the encrypted prefix.
func Encrypted(stored string) bool { return strings.HasPrefix(stored, prefix) }
