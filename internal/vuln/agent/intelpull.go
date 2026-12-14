package agent

// Intelligence snapshot pull.
//
// An enrolled agent can replace its whole intelligence cache with the
// server's verified snapshot instead of synchronizing NVD itself. The flow
// is the same discipline as self-update: download to a temp file, verify the
// SHA-256 the server committed to, validate the SQLite file opens cleanly,
// and only then atomically swap it in — a failed or interrupted download
// leaves the previous dataset untouched.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/nvd"
	_ "modernc.org/sqlite"
)

// PullIntelResult reports one snapshot pull.
type PullIntelResult struct {
	Pulled  bool
	Bytes   int64
	SHA256  string
	BuiltAt string
	Reason  string
}

// PullIntel downloads the server's intelligence snapshot and swaps it in.
func PullIntel(ctx context.Context, cfg Config, cachePath string, logf func(format string, args ...any)) (PullIntelResult, error) {
	res := PullIntelResult{}
	if strings.TrimSpace(cfg.Server) == "" {
		res.Reason = "this agent is not enrolled; enroll first (clanker-guard-agent enroll ...)"
		return res, nil
	}
	if strings.TrimSpace(cfg.Token) == "" {
		res.Reason = "this agent has no credential; enroll first"
		return res, nil
	}
	if err := ValidateTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		return res, err
	}

	url := strings.TrimRight(cfg.Server, "/") + "/api/intel/snapshot"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	// Do NOT set Accept-Encoding manually: Go's transport adds gzip and
	// decompresses transparently only when it set the header itself, and
	// the committed checksum covers the uncompressed bytes.
	// A large transfer, but never an unbounded one. A stalled connection must
	// fail so the watcher retries instead of blocking on it forever: the whole
	// pull is capped, and the reader below cancels it if no bytes arrive for
	// stallTimeout (a half-open TCP connection looks exactly like that).
	ctx, cancel := context.WithTimeout(ctx, pullTotalTimeout)
	defer cancel()
	ctx, cancelStall := context.WithCancel(ctx)
	defer cancelStall()
	stall := time.AfterFunc(stallTimeout, cancelStall)
	defer stall.Stop()
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return res, fmt.Errorf("could not reach the server: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return res, fmt.Errorf("the server refused this agent's credential (HTTP %d)", resp.StatusCode)
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return res, fmt.Errorf("the server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	expect := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Intel-SHA256")))
	res.BuiltAt = resp.Header.Get("X-Intel-Built-At")
	if len(expect) != 64 {
		return res, fmt.Errorf("the server did not commit to a snapshot checksum")
	}

	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, err
	}
	tmp, err := os.CreateTemp(dir, ".intel-pull-*")
	if err != nil {
		return res, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), &progressReader{r: resp.Body, stall: stall})
	if err != nil {
		tmp.Close()
		if ctx.Err() != nil {
			return res, fmt.Errorf("download stalled after %d bytes (no data for %s, or longer than %s total); the previous dataset is unchanged",
				n, stallTimeout, pullTotalTimeout)
		}
		return res, fmt.Errorf("download interrupted after %d bytes: %w", n, err)
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != expect {
		return res, fmt.Errorf("checksum mismatch: downloaded %s, server committed to %s; refusing the snapshot", got, expect)
	}
	if err := verifySQLite(tmpName); err != nil {
		return res, fmt.Errorf("the downloaded snapshot is not a valid database: %w", err)
	}
	// Checksums alone do not show that a server has finished syncing its feeds.
	// Preserve usable local application evidence on a failed or older refresh.
	next, err := SnapshotCVETime(ctx, tmpName)
	if err != nil {
		return res, fmt.Errorf("incompatible intelligence snapshot: %w", err)
	}
	if _, err := os.Stat(cachePath); err == nil {
		prev, err := SnapshotCVETime(ctx, cachePath)
		if err != nil {
			return res, fmt.Errorf("read installed intelligence: %w", err)
		}
		if !prev.IsZero() && next.Before(prev) {
			return res, fmt.Errorf("snapshot CVE data is missing or older than the installed dataset")
		}
	}
	// The snapshot holds only shared intelligence. This endpoint's own history
	// lives in the dataset being replaced, so carry it across before the swap.
	if err := carryLocalHistory(tmpName, cachePath); err != nil {
		return res, fmt.Errorf("keep local history: %w", err)
	}
	if err := verifySQLite(tmpName); err != nil {
		return res, fmt.Errorf("the snapshot is not a valid database after carrying local history: %w", err)
	}

	// Swap reversibly: set the previous dataset aside, install the new one, and
	// put the previous dataset back if the install fails. The endpoint never
	// ends up without a usable dataset.
	previous := cachePath + ".previous"
	hadPrevious := false
	if _, err := os.Stat(cachePath); err == nil {
		if err := renameFile(cachePath, previous); err != nil {
			return res, fmt.Errorf("set aside the previous dataset: %w", err)
		}
		hadPrevious = true
	}
	if err := renameFile(tmpName, cachePath); err != nil {
		if hadPrevious {
			_ = renameFile(previous, cachePath)
		}
		return res, fmt.Errorf("install snapshot: %w", err)
	}
	res.Pulled = true
	res.Bytes = n
	res.SHA256 = expect
	return res, nil
}

// Download bounds. Both are variables so tests can shorten them.
var (
	// stallTimeout is how long a download may receive no bytes before it is
	// aborted.
	stallTimeout = 90 * time.Second
	// pullTotalTimeout caps the whole pull, including verification and install.
	pullTotalTimeout = 45 * time.Minute
)

// progressReader resets the stall timer on every successful read, so a slow but
// progressing transfer is never aborted while a stalled one is.
type progressReader struct {
	r     io.Reader
	stall *time.Timer
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 && p.stall != nil {
		p.stall.Reset(stallTimeout)
	}
	return n, err
}

// renameFile is os.Rename; tests replace it to simulate an interrupted install.
var renameFile = os.Rename

// localHistoryTables are endpoint-local tables that survive a snapshot install.
var localHistoryTables = []string{"runs", "scan_jobs"}

// carryLocalHistory copies this endpoint's local history from the dataset being
// replaced into the new file. Missing tables are skipped; existing rows win.
func carryLocalHistory(newPath, oldPath string) error {
	if _, err := os.Stat(oldPath); err != nil {
		return nil // nothing local to keep
	}
	db, err := openSQLiteRW(newPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`ATTACH DATABASE ? AS old`, oldPath); err != nil {
		return fmt.Errorf("attach previous dataset: %w", err)
	}
	defer db.Exec(`DETACH DATABASE old`)
	for _, table := range localHistoryTables {
		var inOld int
		if err := db.QueryRow(`SELECT COUNT(*) FROM old.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&inOld); err != nil {
			return err
		}
		if inOld == 0 {
			continue
		}
		var inNew int
		if err := db.QueryRow(`SELECT COUNT(*) FROM main.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&inNew); err != nil {
			return err
		}
		if inNew == 0 {
			var ddl string
			if err := db.QueryRow(`SELECT sql FROM old.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&ddl); err != nil {
				return err
			}
			if _, err := db.Exec(ddl); err != nil {
				return fmt.Errorf("recreate %s: %w", table, err)
			}
		}
		if _, err := db.Exec(fmt.Sprintf(`INSERT OR IGNORE INTO main.%s SELECT * FROM old.%s`, table, table)); err != nil {
			return fmt.Errorf("carry %s: %w", table, err)
		}
	}
	return nil
}

// verifySQLite checks the downloaded file opens and passes a quick integrity
// check, so a truncated-but-matching-hash corruption (compromised server)
// still cannot install a broken dataset.
func verifySQLite(path string) error {
	db, err := openSQLite(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var ok string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&ok); err != nil {
		return err
	}
	if ok != "ok" {
		return fmt.Errorf("quick_check reported %q", ok)
	}
	return nil
}

// SnapshotCVETime returns the source sync time. A database with no usable
// application feed has a zero timestamp, even if it has other intelligence.
func SnapshotCVETime(ctx context.Context, path string) (time.Time, error) {
	db, err := openSQLite(path)
	if err != nil {
		return time.Time{}, err
	}
	defer db.Close()
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('nvd_cves','nvd_sync_history')`).Scan(&tables); err != nil {
		return time.Time{}, err
	}
	if tables == 0 {
		return time.Time{}, nil
	}
	if tables != 2 {
		return time.Time{}, fmt.Errorf("incomplete NVD schema")
	}
	last, ok, err := nvd.NewStore(db).UsableCVEs(ctx)
	if err != nil || !ok {
		return time.Time{}, err
	}
	return last.FinishedAt, nil
}
