package msrc

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

// Ingestion.
//
// Microsoft publishes one CVRF document per monthly security release. A Windows correlation
// needs the KB → CVE mapping for the months the fleet could plausibly be missing, which is a
// bounded window by default (six months) and configurable. The bound is *reported*: the sync
// record says how many documents were available, how many were imported and which were skipped,
// because a silent cap would make "no findings" mean "not looked at".

// DefaultIndexURL is Microsoft's Security Update Guide API.
const DefaultIndexURL = "https://api.msrc.microsoft.com/cvrf/v3.0"

// DefaultMonths is how far back a first sync reaches. Build-level Windows correlation
// needs the advisory documents published after an endpoint's installed cumulative update,
// and a typical unpatched host can be more than a year behind. Twenty-four months covers
// the supported Windows servicing window while keeping the first sync bounded; operators
// can request more history with --msrc-months.
const DefaultMonths = 24

// MaxMonths bounds a single sync request to the full published history so a typo cannot
// ask for an unbounded crawl.
const MaxMonths = 132

// SyncOptions configures one ingestion run.
type SyncOptions struct {
	Months   int
	IndexURL string
	HTTP     *http.Client
	Log      *slog.Logger
	// Now is injectable for tests.
	Now func() time.Time
}

// SyncState is what a sync recorded, for health reporting.
type SyncState struct {
	SyncedAt  time.Time `json:"synced_at"`
	Documents int       `json:"documents"` // imported/refreshed in this run
	Stored    int       `json:"documents_stored,omitempty"`
	Available int       `json:"documents_available"`
	Skipped   []string  `json:"documents_skipped,omitempty"`
	CVE       int       `json:"cves"`
	Fixes     int       `json:"fixes"`
	Months    int       `json:"months"`
	Error     string    `json:"error,omitempty"`
}

// EnsureSchema creates the advisory tables (additive; safe on an existing cache).
func EnsureSchema(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("schema database is nil")
	}
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		return err
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS msrc_products (
			product_id TEXT PRIMARY KEY,
			name       TEXT NOT NULL,
			family     TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS msrc_cves (
			cve       TEXT PRIMARY KEY,
			title     TEXT NOT NULL DEFAULT '',
			severity  TEXT NOT NULL DEFAULT '',
			cvss      REAL NOT NULL DEFAULT 0,
			document  TEXT NOT NULL DEFAULT '',
			updated   TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS msrc_fixes (
			cve              TEXT NOT NULL,
			kb               TEXT NOT NULL,
			product_id       TEXT NOT NULL DEFAULT '',
			fixed_build      TEXT NOT NULL DEFAULT '',
			restart_required TEXT NOT NULL DEFAULT '',
			supersedes       TEXT NOT NULL DEFAULT '',
			url              TEXT NOT NULL DEFAULT '',
			document         TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (cve, kb, product_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_msrc_fixes_kb ON msrc_fixes(kb)`,
		`CREATE TABLE IF NOT EXISTS msrc_sync (
			id         INTEGER PRIMARY KEY CHECK (id = 1),
			synced_at  TEXT NOT NULL,
			state      TEXT NOT NULL
		)`,
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			return fmt.Errorf("prepare MSRC tables: %w", err)
		}
	}
	// Additive columns keep old caches usable in place. FixedBuild is the
	// authoritative build threshold for build-level correlation; older rows have
	// an empty value until the document is refreshed.
	for _, col := range []struct{ name, ddl string }{
		{"fixed_build", "ALTER TABLE msrc_fixes ADD COLUMN fixed_build TEXT NOT NULL DEFAULT ''"},
		{"restart_required", "ALTER TABLE msrc_fixes ADD COLUMN restart_required TEXT NOT NULL DEFAULT ''"},
	} {
		if !tableHasColumn(db, "msrc_fixes", col.name) {
			if _, err := db.Exec(col.ddl); err != nil {
				return fmt.Errorf("msrc_fixes add %s: %w", col.name, err)
			}
		}
	}
	// Legacy caches predate these primary keys; CREATE TABLE IF NOT EXISTS
	// leaves the old shape alone, so the sync upserts need equivalent unique
	// conflict targets.
	migrations := []struct {
		table, index string
		cols         []string
	}{
		{"msrc_products", "idx_msrc_products_pk", []string{"product_id"}},
		{"msrc_cves", "idx_msrc_cves_pk", []string{"cve"}},
		{"msrc_fixes", "idx_msrc_fixes_pk", []string{"cve", "kb", "product_id"}},
		{"msrc_sync", "idx_msrc_sync_pk", []string{"id"}},
	}
	for _, m := range migrations {
		cols := strings.Join(m.cols, ", ")
		create := fmt.Sprintf(`CREATE UNIQUE INDEX IF NOT EXISTS %s ON %s(%s)`, m.index, m.table, cols)
		if _, err := db.Exec(create); err == nil {
			continue
		} else if !strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			return fmt.Errorf("msrc %s unique index: %w", m.table, err)
		}
		if _, err := db.Exec(fmt.Sprintf(
			`DELETE FROM %s WHERE rowid NOT IN (SELECT MAX(rowid) FROM %s GROUP BY %s)`,
			m.table, m.table, cols)); err != nil {
			return fmt.Errorf("msrc %s dedupe: %w", m.table, err)
		}
		if _, err := db.Exec(create); err != nil {
			return fmt.Errorf("msrc %s unique index: %w", m.table, err)
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_msrc_fixes_fixed_build ON msrc_fixes(fixed_build)`); err != nil {
		return fmt.Errorf("msrc_fixes fixed_build index: %w", err)
	}
	return nil
}

// tableHasColumn reports whether a table has a column; used for additive SQLite
// migrations that must be safe to run repeatedly.
func tableHasColumn(db *sql.DB, table, column string) bool {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return false
		}
		if strings.EqualFold(name, column) {
			return true
		}
	}
	return false
}

// storedDocuments returns document ids whose fixes already carry FixedBuild
// metadata. Older syncs stored KB/CVE rows without FixedBuild; those documents
// are re-fetched once so build-level correlation has authoritative thresholds.
func storedDocuments(db *sql.DB) map[string]bool {
	out := map[string]bool{}
	rows, err := db.Query(`SELECT DISTINCT document FROM msrc_fixes WHERE fixed_build <> ''`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err == nil && doc != "" {
			out[doc] = true
		}
	}
	return out
}

// StoredDocumentCount counts distinct advisory documents present in the cache.
func StoredDocumentCount(db *sql.DB) int {
	rows, err := db.Query(`SELECT DISTINCT document FROM msrc_fixes UNION SELECT DISTINCT document FROM msrc_cves`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err == nil && strings.TrimSpace(doc) != "" {
			n++
		}
	}
	return n
}

// HasFixedBuildData reports whether any stored fix carries build metadata.
func HasFixedBuildData(db *sql.DB) bool {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM msrc_fixes WHERE fixed_build <> ''`).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// DocumentCoverage describes the advisory history currently stored, for scan
// diagnostics and incomplete-evidence decisions.
type DocumentCoverage struct {
	Documents      int    `json:"documents"`
	OldestDocument string `json:"oldest_document,omitempty"`
	NewestDocument string `json:"newest_document,omitempty"`
	FixedBuildRows int    `json:"fixed_build_rows"`
}

// Coverage summarizes which advisory documents and fixed-build records are stored.
func Coverage(ctx context.Context, db *sql.DB) (DocumentCoverage, error) {
	var out DocumentCoverage
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM msrc_fixes WHERE fixed_build <> ''`).Scan(&out.FixedBuildRows); err != nil {
		return out, nil // table absent = no coverage, not a hard failure
	}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT document FROM msrc_cves WHERE document <> '' UNION SELECT DISTINCT document FROM msrc_fixes WHERE document <> ''`)
	if err != nil {
		return out, nil
	}
	defer rows.Close()
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			continue
		}
		doc = strings.TrimSpace(doc)
		if doc == "" {
			continue
		}
		out.Documents++
		if out.OldestDocument == "" || DocumentOrder(doc) < DocumentOrder(out.OldestDocument) {
			out.OldestDocument = doc
		}
		if out.NewestDocument == "" || DocumentOrder(doc) > DocumentOrder(out.NewestDocument) {
			out.NewestDocument = doc
		}
	}
	return out, nil
}

// DocumentOrder turns an MSRC document id ("2025-Nov" or "Nov-2025") into a
// sortable integer (year*100+month). Unknown formats sort to zero.
func DocumentOrder(doc string) int {
	parts := strings.SplitN(strings.TrimSpace(doc), "-", 2)
	if len(parts) != 2 {
		return 0
	}
	months := map[string]int{
		"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
		"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
	}
	parseYear := func(s string) int {
		s = strings.TrimSpace(s)
		if len(s) != 4 {
			return 0
		}
		y := 0
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0
			}
			y = y*10 + int(r-'0')
		}
		return y
	}
	parseMonth := func(s string) int {
		s = strings.ToLower(strings.TrimSpace(s))
		if len(s) < 3 {
			return 0
		}
		return months[s[:3]]
	}
	year, month := parseYear(parts[0]), parseMonth(parts[1])
	if year == 0 || month == 0 {
		year, month = parseYear(parts[1]), parseMonth(parts[0])
	}
	if year == 0 || month == 0 {
		return 0
	}
	return year*100 + month
}

type indexEntry struct {
	ID          string `json:"ID"`
	Title       string `json:"DocumentTitle"`
	ReleaseDate string `json:"InitialReleaseDate"`
	CvrfURL     string `json:"CvrfUrl"`
}

var securityTitle = regexp.MustCompile(`(?i)security updates`)

// Sync imports the last N monthly security documents.
func Sync(ctx context.Context, db *sql.DB, opts SyncOptions) (SyncState, error) {
	if opts.Months <= 0 {
		opts.Months = DefaultMonths
	}
	if opts.Months > MaxMonths {
		opts.Months = MaxMonths
	}
	if opts.IndexURL == "" {
		opts.IndexURL = DefaultIndexURL
	}
	if opts.HTTP == nil {
		opts.HTTP = &http.Client{Timeout: 90 * time.Second}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := EnsureSchema(db); err != nil {
		return SyncState{}, err
	}
	state := SyncState{SyncedAt: opts.Now().UTC(), Months: opts.Months}

	entries, err := fetchIndex(ctx, opts)
	if err != nil {
		state.Error = err.Error()
		recordSync(db, state)
		return state, err
	}
	// Only security bundles: the index also lists release notes and out-of-band pages.
	var security []indexEntry
	for _, e := range entries {
		if securityTitle.MatchString(e.Title) {
			security = append(security, e)
		}
	}
	sort.Slice(security, func(i, j int) bool { return security[i].ReleaseDate > security[j].ReleaseDate })
	state.Available = len(security)
	if len(security) > opts.Months {
		for _, skipped := range security[opts.Months:] {
			state.Skipped = append(state.Skipped, skipped.ID)
		}
		security = security[:opts.Months]
	}

	// Incremental sync: keep older imported bundles, refresh the newest two
	// (Microsoft revises documents) and fetch anything missing or lacking
	// FixedBuild metadata. Re-downloading the whole history every day would make
	// a daily scan slow and fragile for no benefit.
	existing := storedDocuments(db)
	for i, e := range security {
		if err := ctx.Err(); err != nil {
			state.Error = err.Error()
			recordSync(db, state)
			return state, err
		}
		if i >= 2 && existing[e.ID] {
			continue
		}
		doc, err := fetchDocument(ctx, opts, e)
		if err != nil {
			// One bad month must not throw away the others, but it is recorded.
			if opts.Log != nil {
				opts.Log.Warn("msrc document failed", "document", e.ID, "err", err)
			}
			state.Skipped = append(state.Skipped, e.ID+" (failed: "+err.Error()+")")
			continue
		}
		cves, fixes, err := storeDocument(db, doc)
		if err != nil {
			state.Error = err.Error()
			recordSync(db, state)
			return state, err
		}
		state.Documents++
		state.CVE += cves
		state.Fixes += fixes
	}
	if state.Documents == 0 {
		state.Error = "no MSRC documents were imported"
		recordSync(db, state)
		return state, fmt.Errorf("%s", state.Error)
	}
	state.Stored = StoredDocumentCount(db)
	recordSync(db, state)
	return state, nil
}

func fetchIndex(ctx context.Context, opts SyncOptions) ([]indexEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.IndexURL+"/updates", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := opts.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch MSRC index: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch MSRC index: HTTP %d", res.StatusCode)
	}
	var body struct {
		Value []indexEntry `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode MSRC index: %w", err)
	}
	if len(body.Value) == 0 {
		return nil, fmt.Errorf("MSRC index returned no updates")
	}
	return body.Value, nil
}

func fetchDocument(ctx context.Context, opts SyncOptions, e indexEntry) (Document, error) {
	url := strings.TrimSpace(e.CvrfURL)
	if url == "" {
		url = opts.IndexURL + "/cvrf/" + e.ID
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Document{}, err
	}
	req.Header.Set("Accept", "application/xml")
	res, err := opts.HTTP.Do(req)
	if err != nil {
		return Document{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Document{}, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	// A monthly document is ~9 MB; the cap is generous but not unbounded.
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return Document{}, err
	}
	doc, err := ParseDocument(raw)
	if err != nil {
		return Document{}, err
	}
	if doc.ID == "" {
		doc.ID = e.ID
	}
	return doc, nil
}

// storeDocument upserts one parsed document and reconciles fix rows.
//
// A refreshed document replaces its own fix rows, and a newer document becomes
// authoritative for a CVE/product pair: older lower FixedBuild rows are removed
// or skipped so they cannot survive and mask a vulnerable host.
func storeDocument(db *sql.DB, doc Document) (int, int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339)
	// Refreshing a published document must not leave rows that disappeared
	// from the new revision (for example, a replaced KB/fixed build).
	if _, err := tx.Exec(`DELETE FROM msrc_fixes WHERE document = ?`, doc.ID); err != nil {
		return 0, 0, err
	}
	for id, p := range doc.Products {
		if _, err := tx.Exec(`INSERT INTO msrc_products (product_id, name, family) VALUES (?,?,?)
			ON CONFLICT(product_id) DO UPDATE SET name=excluded.name, family=excluded.family`,
			id, p.Name, strings.Join(p.Family, "/")); err != nil {
			return 0, 0, err
		}
	}
	cves, fixes := 0, 0
	docOrder := DocumentOrder(doc.ID)
	for _, c := range doc.CVEs {
		if _, err := tx.Exec(`INSERT INTO msrc_cves (cve, title, severity, cvss, document, updated)
			VALUES (?,?,?,?,?,?)
			ON CONFLICT(cve) DO UPDATE SET
				title=CASE WHEN excluded.title <> '' THEN excluded.title ELSE title END,
				severity=CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE severity END,
				cvss=MAX(cvss, excluded.cvss), document=excluded.document, updated=excluded.updated`,
			c.ID, c.Title, c.Severity, c.CVSS, doc.ID, now); err != nil {
			return 0, 0, err
		}
		cves++
		for _, f := range c.Fixes {
			newer, err := hasNewerFixDocument(tx, c.ID, f.ProductID, docOrder, doc.ID)
			if err != nil {
				return 0, 0, err
			}
			if newer {
				// A later advisory document already carries the authoritative
				// fix for this CVE/product; never resurrect an older row.
				continue
			}
			if _, err := tx.Exec(`DELETE FROM msrc_fixes WHERE cve = ? AND product_id = ? AND document <> ?`,
				c.ID, f.ProductID, doc.ID); err != nil {
				return 0, 0, err
			}
			if _, err := tx.Exec(`INSERT INTO msrc_fixes (cve, kb, product_id, fixed_build, restart_required, supersedes, url, document)
				VALUES (?,?,?,?,?,?,?,?)
				ON CONFLICT(cve, kb, product_id) DO UPDATE SET
					fixed_build=CASE WHEN excluded.fixed_build <> '' THEN excluded.fixed_build ELSE fixed_build END,
					restart_required=CASE WHEN excluded.restart_required <> '' THEN excluded.restart_required ELSE restart_required END,
					supersedes=excluded.supersedes, url=excluded.url, document=excluded.document`,
				c.ID, f.KB, f.ProductID, f.FixedBuild, f.RestartRequired, strings.Join(f.Supersedes, ","), f.URL, doc.ID); err != nil {
				return 0, 0, err
			}
			fixes++
		}
	}
	return cves, fixes, tx.Commit()
}

// hasNewerFixDocument reports whether a later advisory document already has a
// fix row for this CVE/product pair. Same-order id spellings are treated as
// the same release, not as newer.
func hasNewerFixDocument(tx *sql.Tx, cve, productID string, order int, currentDoc string) (bool, error) {
	rows, err := tx.Query(`SELECT DISTINCT document FROM msrc_fixes WHERE cve = ? AND product_id = ?`,
		cve, productID)
	if err != nil {
		return false, err
	}
	var docs []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return false, err
		}
		if strings.TrimSpace(d) != "" && !strings.EqualFold(strings.TrimSpace(d), strings.TrimSpace(currentDoc)) {
			docs = append(docs, d)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	for _, d := range docs {
		if DocumentOrder(d) > order {
			return true, nil
		}
	}
	return false, nil
}

func recordSync(db *sql.DB, state SyncState) {
	raw, _ := json.Marshal(state)
	_, _ = db.Exec(`INSERT INTO msrc_sync (id, synced_at, state) VALUES (1,?,?)
		ON CONFLICT(id) DO UPDATE SET synced_at=excluded.synced_at, state=excluded.state`,
		state.SyncedAt.Format(time.RFC3339), string(raw))
}

// LastSync returns the recorded state, when one exists.
func LastSync(db *sql.DB) (SyncState, bool) {
	var raw string
	if err := db.QueryRow(`SELECT state FROM msrc_sync WHERE id = 1`).Scan(&raw); err != nil {
		return SyncState{}, false
	}
	var st SyncState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return SyncState{}, false
	}
	return st, true
}

// StoreDocumentForTest exposes one parsed document to other packages' tests.
func StoreDocumentForTest(db *sql.DB, doc Document) error {
	_, _, err := storeDocument(db, doc)
	return err
}

// RecordSyncStateForTest stores a sync state for cross-package fixtures.
func RecordSyncStateForTest(db *sql.DB, st SyncState) {
	recordSync(db, st)
}
