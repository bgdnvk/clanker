package sbom

import "os"

func fileHasPrefix(path string, prefix []byte) bool {
	f, err := os.Open(path) // #nosec G304 -- internal temporary spool file under the scan's private temp dir
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, len(prefix))
	if n, _ := f.Read(buf); n != len(prefix) {
		return false
	}
	for i := range prefix {
		if buf[i] != prefix[i] {
			return false
		}
	}
	return true
}
