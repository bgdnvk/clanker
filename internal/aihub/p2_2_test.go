package aihub

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialAndMasterKeyPermissionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredential("openai", "sk-test-secret"); err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(dir, "credentials.json")
	if err := os.Chmod(credPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Credential("openai"); err == nil {
		t.Fatal("0644 credentials.json was accepted")
	}
	if err := os.Chmod(credPath, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "master.key")
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	// A fresh Store has no cached key and must read master.key from disk.
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st2.Credential("openai"); err == nil {
		t.Fatal("0640 master.key was accepted")
	}
}
