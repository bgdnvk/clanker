// Package securefile holds the file-permission rules for credential material.
//
// Secrets kept on disk (auth credentials, integration tokens, encryption keys)
// must not be readable by other accounts on the host. The helpers here make that
// a hard load-time requirement rather than an advisory warning.
package securefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrInsecurePermissions means a credential file exists but is accessible by
// group or other accounts.
var ErrInsecurePermissions = errors.New("credential file permissions are too open")

// Check0600 fails closed when an existing file grants any group/other access.
// A missing file is allowed: callers treat it as "not configured".
func Check0600(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory, expected a credential file", path)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("%w: %s is mode %04o; run chmod 600 %s", ErrInsecurePermissions, path, mode, path)
	}
	return nil
}

// WriteFile0600 atomically writes data with mode 0600. The temporary file is
// created 0600 before any bytes are written, then renamed into place.
func WriteFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}
