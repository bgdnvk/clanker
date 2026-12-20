package secretbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpenRoundTripAndLegacyPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.key")
	box, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("nvd_api_key", "plaintest-key")
	if err != nil {
		t.Fatal(err)
	}
	if !Encrypted(sealed) || strings.Contains(sealed, "plaintest-key") {
		t.Fatalf("sealed value = %q", sealed)
	}
	got, err := box.Open("nvd_api_key", sealed)
	if err != nil || got != "plaintest-key" {
		t.Fatalf("opened = %q, %v", got, err)
	}
	// AAD mismatch must fail.
	if _, err := box.Open("webhook_secret", sealed); err == nil {
		t.Fatal("AAD mismatch decrypted")
	}
	// Legacy plaintext stays readable.
	if got, err := box.Open("x", "legacy"); err != nil || got != "legacy" {
		t.Fatalf("legacy = %q %v", got, err)
	}
	// Key file is 0600 and reused across loads.
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v %v", info, err)
	}
	again, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Open("nvd_api_key", sealed); err != nil || got != "plaintest-key" {
		t.Fatalf("reopened = %q %v", got, err)
	}
}

func TestEnvKeyAllowsNoKeyFile(t *testing.T) {
	t.Setenv("CLANKER_GUARD_SECRET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	box, err := LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("k", "v")
	if err != nil || sealed == "" {
		t.Fatalf("seal: %v", err)
	}
	if got, err := box.Open("k", sealed); err != nil || got != "v" {
		t.Fatalf("open = %q %v", got, err)
	}
	t.Setenv("CLANKER_GUARD_SECRET_KEY", "not-a-valid-key")
	if _, err := LoadOrCreate(""); err == nil {
		t.Fatal("invalid env key accepted")
	}
}

func TestInsecureKeyFileFailsClosed(t *testing.T) {
	t.Setenv("CLANKER_GUARD_SECRET_KEY", "")
	path := filepath.Join(t.TempDir(), "secrets.key")
	if err := os.WriteFile(path, make([]byte, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(path); err == nil {
		t.Fatal("0644 secret key file was accepted")
	}
}
