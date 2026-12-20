package api

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/internal/sqlitepath"
)

// buildSnapshotEnvVar is set on a child invocation of this same binary that
// builds the snapshot and exits. Building in a separate process avoids
// in-process SQLite interactions between the server's own connections and
// the long read transaction over the live database (observed as transient
// BUSY/IOERR_SEEK failures on the production dataset).
const buildSnapshotEnvVar = "CLANKER_GUARD_BUILD_SNAPSHOT"

// The intelligence snapshot.
//
// Enrolled agents can pull the entire intelligence dataset from their server
// instead of synchronizing NVD themselves: one download, already verified
// and already imported. The snapshot contains ONLY the intelligence tables —
// never settings (which may hold the NVD API key), agent credentials, runs,
// remediation work or the audit diary. It is built with SQLite's own
// cross-database copy (consistent under WAL) into a fresh file, SHA-256
// stamped, gzip-streamed, and regenerated whenever a sync changes the
// dataset.

// snapshotTables are the tables an agent needs to assess offline. Everything
// else stays on the server.
var snapshotTables = []string{
	"advisories", "advisory_packages",
	"kev", "epss", "sync_state",
	"nvd_cves", "nvd_cpe_matches", "nvd_cpes", "nvd_sync_history", "nvd_eval_cache",
	"msrc_products", "msrc_cves", "msrc_fixes", "msrc_sync",
}

// snapshotIndexes recreate the lookup indexes on the copy.
var snapshotIndexes = []string{
	`CREATE INDEX IF NOT EXISTS idx_advisory_packages_pkg ON advisory_packages(ecosystem, package)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cves_status ON nvd_cves(vuln_status)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cpm_vp ON nvd_cpe_matches(vendor, product)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cpm_cve ON nvd_cpe_matches(cve_id)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cpes_vp ON nvd_cpes(vendor, product)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_sync_source ON nvd_sync_history(source, started_at)`,
}

type snapshotCache struct {
	mu       sync.Mutex
	path     string
	sha256   string
	builtAt  time.Time
	building bool
	dirty    bool
	done     chan struct{} // closed when an in-progress build finishes
}

const (
	snapshotFileName      = "intel-snapshot.db"
	snapshotFormat        = 1 // bump when changing the agent snapshot schema
	snapshotFreshness     = 24 * time.Hour
	snapshotBuildDeadline = 10 * time.Minute
	snapshotWaitTimeout   = 45 * time.Second
)

// handleIntelSnapshot streams the current intelligence snapshot. Any
// authenticated principal may download it; the content is intelligence, not
// assessment data.
func (s *Server) handleIntelSnapshot(w http.ResponseWriter, r *http.Request) {
	// Agents authenticate with their bearer token; sessions work too.
	if !s.snapshotAuthorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in or send a valid agent token")
		return
	}
	// Snapshot downloads can exceed the ordinary HTTP response limit. Keep
	// this extension local to the stream and below the agent's pull budget.
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(45 * time.Minute))
	path, sum, err := s.intelSnapshot(r.Context())
	if err != nil {
		// A snapshot that is still being built is a transient state, not a
		// client error: tell the agent to retry shortly.
		writeError(w, http.StatusServiceUnavailable, "snapshot_building", "the snapshot is being built right now; retry in a minute: "+err.Error())
		return
	}
	f, err := os.Open(path) // #nosec G304 -- path is an internal snapshot file under the configured cache directory
	if err != nil {
		writeError(w, http.StatusInternalServerError, "snapshot_error", err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "snapshot_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("X-Intel-SHA256", sum)
	s.snapshot.mu.Lock()
	builtAt := s.snapshot.builtAt
	s.snapshot.mu.Unlock()
	w.Header().Set("X-Intel-Built-At", builtAt.UTC().Format(time.RFC3339))
	w.Header().Set("X-Intel-Size", fmt.Sprintf("%d", st.Size()))

	gz := gzip.NewWriter(w)
	// Flush periodically so a slow link still gets real progress and the
	// connection cannot be mistaken for dead. The middleware may wrap the
	// writer, so the flusher is optional.
	flusher, _ := w.(http.Flusher)
	flushing := &flushingWriter{w: gz, flusher: flusher, every: 1 << 20}
	if _, err := io.Copy(flushing, f); err != nil {
		return // client went away; nothing to salvage
	}
	_ = gz.Close()
}

type flushingWriter struct {
	w       io.Writer
	flusher http.Flusher
	every   int64
	written int64
}

func (f *flushingWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	f.written += int64(n)
	if f.written >= f.every {
		f.written = 0
		if f.flusher != nil {
			f.flusher.Flush()
		}
	}
	return n, err
}

// snapshotAuthorized accepts an agent bearer token, an authenticated session
// or the deployment token. The route is exempt from the auth middleware
// (publicAPIPaths) because agents do not hold sessions, so authentication
// happens entirely here.
func (s *Server) snapshotAuthorized(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		if _, err := s.fleet.Authenticate(r.Context(), strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))); err == nil {
			return true
		}
		// An invalid bearer never falls through to the session paths.
		return false
	}
	if s.authRequired() {
		method, _ := s.authenticate(r)
		return method != authNone
	}
	return true
}

// intelSnapshot returns the snapshot file and its SHA-256. A warm cache is
// served immediately; a stale one is served while a background rebuild runs;
// a missing one is built (in the background after startup, so only the very
// first pull on a fresh deployment ever blocks).
func (s *Server) intelSnapshot(ctx context.Context) (string, string, error) {
	s.snapshot.mu.Lock()
	fresh := s.snapshot.path != "" && time.Since(s.snapshot.builtAt) <= snapshotFreshness
	if fresh {
		path, sum := s.snapshot.path, s.snapshot.sha256
		s.snapshot.mu.Unlock()
		return path, sum, nil
	}
	if s.snapshot.path != "" {
		// Stale but present: serve it and refresh in the background. The
		// alternative — building on the request path — can exceed a proxy
		// timeout on a large dataset and 504 the agent.
		path, sum := s.snapshot.path, s.snapshot.sha256
		s.snapshot.mu.Unlock()
		s.runGuarded("snapshot_warm", func() { s.ensureSnapshotWarm(false) })
		return path, sum, nil
	}
	if s.snapshot.building {
		done := s.snapshot.done
		s.snapshot.mu.Unlock()
		select {
		case <-done:
			return s.intelSnapshot(ctx)
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(snapshotWaitTimeout):
			return "", "", fmt.Errorf("snapshot build has not finished within %s", snapshotWaitTimeout)
		}
	}
	// Nothing built yet (fresh deployment): build synchronously so the
	// first agent pull works, and pre-warming will keep it fresh after that.
	s.snapshot.building = true
	s.snapshot.done = make(chan struct{})
	done := s.snapshot.done
	s.snapshot.mu.Unlock()
	if err := s.buildAndSwapSnapshot(); err != nil {
		s.snapshot.mu.Lock()
		s.snapshot.building = false
		close(done)
		s.snapshot.mu.Unlock()
		return "", "", err
	}
	s.snapshot.mu.Lock()
	s.snapshot.building = false
	close(done)
	path, sum := s.snapshot.path, s.snapshot.sha256
	s.snapshot.mu.Unlock()
	return path, sum, nil
}

// ensureSnapshotWarm rebuilds the snapshot in the background. It coalesces:
// concurrent triggers during a build set the dirty flag, and the build loops
// once more instead of racing. When force is false, a fresh snapshot is left
// alone.
func (s *Server) ensureSnapshotWarm(force bool) {
	s.snapshot.mu.Lock()
	if s.snapshot.building {
		if force {
			s.snapshot.dirty = true
		}
		s.snapshot.mu.Unlock()
		return
	}
	if !force && s.snapshot.path != "" && time.Since(s.snapshot.builtAt) <= snapshotFreshness {
		s.snapshot.mu.Unlock()
		return
	}
	s.snapshot.building = true
	s.snapshot.done = make(chan struct{})
	done := s.snapshot.done
	s.snapshot.mu.Unlock()
	for {
		if err := s.buildAndSwapSnapshot(); err != nil {
			log.Printf("intel snapshot background build failed: %v", err)
		}
		s.snapshot.mu.Lock()
		again := s.snapshot.dirty
		s.snapshot.dirty = false
		close(done)
		if !again {
			s.snapshot.building = false
			s.snapshot.mu.Unlock()
			return
		}
		s.snapshot.done = make(chan struct{})
		done = s.snapshot.done
		s.snapshot.mu.Unlock()
	}
}

// buildAndSwapSnapshot builds a fresh snapshot file, swaps it in and writes
// sidecar files so a later process can adopt it without rebuilding. A build
// can transiently fail while the live database is under heavy write load
// (BUSY/IOERR); retry a few times with a pause before giving up.
func (s *Server) buildAndSwapSnapshot() error {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		if err := s.buildAndSwapSnapshotOnce(); err == nil {
			return nil
		} else {
			lastErr = err
			log.Printf("intel snapshot build attempt %d failed: %v", attempt, err)
		}
		if attempt < 3 {
			time.Sleep(30 * time.Second)
		}
	}
	return lastErr
}

func (s *Server) buildAndSwapSnapshotOnce() error {
	dir := filepath.Dir(s.opts.CachePath)
	tmp := filepath.Join(dir, fmt.Sprintf(".intel-snapshot-%d.db", time.Now().UnixNano()))
	if s.opts.DisableBackgroundJobs {
		// Tests build in-process over tiny datasets; production uses the
		// child process below.
		ctx, cancel := context.WithTimeout(context.Background(), snapshotBuildDeadline)
		defer cancel()
		if err := buildSnapshot(ctx, s.store.DB(), s.opts.CachePath, tmp); err != nil {
			os.Remove(tmp)
			return err
		}
	} else if err := s.runSnapshotBuildProcess(tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	sum, err := sha256File(tmp)
	if err != nil {
		os.Remove(tmp)
		return err
	}
	final := filepath.Join(dir, snapshotFileName)
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.WriteFile(final+".sha256", []byte(sum), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(final+".builtat", []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return err
	}
	s.snapshot.mu.Lock()
	if s.snapshot.path != "" && s.snapshot.path != final {
		_ = os.Remove(s.snapshot.path) // the old snapshot is replaced
	}
	s.snapshot.path = final
	s.snapshot.sha256 = sum
	s.snapshot.builtAt = time.Now().UTC()
	s.snapshot.mu.Unlock()
	return nil
}

// runSnapshotBuildProcess builds the snapshot in a child invocation of this
// binary and waits for it to finish.
func (s *Server) runSnapshotBuildProcess(dst string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), snapshotBuildDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, os.Args[1:]...) // #nosec G204,G702 -- re-executes this binary with its own argument vector; no shell and no untrusted path
	cmd.Env = append(os.Environ(), buildSnapshotEnvVar+"="+dst)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("snapshot build subprocess: %v: %s", err, string(out))
	}
	return nil
}

// BuildSnapshotCLI is the child-process entry point: it builds the snapshot
// from srcPath into dstPath and reports through its exit code.
func BuildSnapshotCLI(srcPath, dstPath string) error {
	os.Remove(dstPath)
	dst, err := sql.Open("sqlite", dstPath+"?_pragma=journal_mode(OFF)&_pragma=synchronous(OFF)")
	if err != nil {
		return err
	}
	defer dst.Close()
	ctx, cancel := context.WithTimeout(context.Background(), snapshotBuildDeadline)
	defer cancel()
	return buildSnapshot(ctx, dst, srcPath, dstPath)
}

// adoptSnapshot reuses a snapshot left by a previous process so a restart
// never forces agents into a cold multi-minute build.
func (s *Server) adoptSnapshot() {
	dir := filepath.Dir(s.opts.CachePath)
	final := filepath.Join(dir, snapshotFileName)
	sumBytes, err1 := os.ReadFile(final + ".sha256") // #nosec G304 -- internal snapshot metadata file beside the cache database
	atBytes, err2 := os.ReadFile(final + ".builtat") // #nosec G304 -- internal snapshot metadata file beside the cache database
	if err1 != nil || err2 != nil || len(strings.TrimSpace(string(sumBytes))) != sha256.Size*2 {
		return
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(string(atBytes)))
	if err != nil || time.Since(at) > snapshotFreshness || at.After(time.Now()) {
		return
	}
	// Older snapshots lost primary keys and cannot support subsequent cache writes.
	db, err := sql.Open("sqlite", sqlitepath.ReadOnly(final))
	if err != nil {
		return
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != snapshotFormat {
		return
	}
	s.snapshot.mu.Lock()
	s.snapshot.path = final
	s.snapshot.sha256 = strings.TrimSpace(string(sumBytes))
	s.snapshot.builtAt = at
	s.snapshot.mu.Unlock()
}

// invalidateIntelSnapshot marks the cached snapshot as needing a rebuild
// after a sync changed the dataset. The previous file stays served until the
// new one is ready; the rebuild happens in the background so no agent pull
// ever waits on (or times out during) a build.
func (s *Server) invalidateIntelSnapshot() {
	if s.opts.DisableBackgroundJobs {
		s.snapshot.mu.Lock()
		warm := s.snapshot.path != "" || s.snapshot.building
		s.snapshot.mu.Unlock()
		if warm {
			s.ensureSnapshotWarm(true)
		}
		return
	}
	s.runGuarded("snapshot_warm", func() { s.ensureSnapshotWarm(true) })
}

// buildSnapshot copies the intelligence tables into a fresh database file.
func buildSnapshot(ctx context.Context, src *sql.DB, srcPath, dstPath string) error {
	os.Remove(dstPath)
	dst, err := sql.Open("sqlite", dstPath+"?_pragma=journal_mode(OFF)&_pragma=synchronous(OFF)")
	if err != nil {
		return err
	}
	defer dst.Close()
	dst.SetMaxOpenConns(1)
	if _, err := dst.ExecContext(ctx, "PRAGMA busy_timeout=5000"); err != nil {
		return err
	}
	// Attach the live database read-only and copy table contents with SQL —
	// one statement per table, consistent because SQLite takes a read
	// transaction for the duration of the copy.
	// Attach read-only: the live database is being written by background
	// syncs while the copy runs, and a read-write attach joins the WAL in a
	// way that surfaces as transient BUSY/IOERR under concurrent load.
	if _, err := dst.ExecContext(ctx, `ATTACH DATABASE ? AS live`, sqlitepath.ReadOnly(srcPath)); err != nil {
		return fmt.Errorf("attach live database: %w", err)
	}
	defer dst.ExecContext(context.Background(), `DETACH DATABASE live`)
	// Hold one consistent read snapshot for all source tables and their
	// sync history, even when a feed update commits during the copy.
	tx, err := dst.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range snapshotTables {
		// CREATE TABLE ... AS SELECT drops primary keys and UNIQUE constraints,
		// so later upserts on the snapshot fail. Recreate each table from the
		// source's own definition, then copy the rows.
		var ddl sql.NullString
		if err := tx.QueryRowContext(ctx,
			`SELECT sql FROM live.sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&ddl); err != nil {
			if err == sql.ErrNoRows {
				// A table the source build does not have yet (older server) is
				// not an error; the agent tolerates its absence.
				continue
			}
			return fmt.Errorf("read definition of %s: %w", t, err)
		}
		if !ddl.Valid || ddl.String == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, ddl.String); err != nil {
			return fmt.Errorf("create %s: %w", t, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(
			`INSERT INTO %s SELECT * FROM live.%s`, t, t)); err != nil {
			return fmt.Errorf("copy %s: %w", t, err)
		}
	}
	for _, idx := range snapshotIndexes {
		if _, err := tx.ExecContext(ctx, idx); err != nil {
			// The table the index belongs to was absent in the source (an
			// agent will tolerate that); anything else is a real failure.
			if strings.Contains(err.Error(), "no such table") {
				continue
			}
			return fmt.Errorf("index: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA main.user_version=%d", snapshotFormat)); err != nil {
		return err
	}
	return tx.Commit()
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the internal snapshot file passed by sha256File caller
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
