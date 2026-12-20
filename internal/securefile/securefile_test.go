package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheck0600FailsClosed(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if err := Check0600(missing); err != nil {
		t.Fatalf("missing file should be allowed: %v", err)
	}
	path := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check0600(path); err != nil {
		t.Fatalf("0600 file rejected: %v", err)
	}
	for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o660, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := Check0600(path); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("mode %o: err = %v, want ErrInsecurePermissions", mode, err)
		}
	}
}

func TestWriteFile0600CreatesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "secret.json")
	if err := WriteFile0600(path, []byte("value")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %o, want 700", dirInfo.Mode().Perm())
	}
}
