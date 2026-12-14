// Package sqlitepath builds file URIs for SQLite read-only connections.
package sqlitepath

import (
	"net/url"
	"path/filepath"
)

// ReadOnly escapes URI delimiters such as # in the OS temporary directory.
// Preserve relative paths and drive letters when constructing the SQLite URI.
func ReadOnly(path string) string {
	return "file:" + (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath() + "?mode=ro"
}
