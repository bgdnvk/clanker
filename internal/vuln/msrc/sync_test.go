package msrc

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// Sync imports the requested number of monthly security bundles, records what it skipped, and
// refuses release notes and unrelated documents.
func TestSyncImportsSecurityBundlesAndReportsSkips(t *testing.T) {
	sv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/updates"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]string{
				{"ID": "2026-Dec", "DocumentTitle": "December 2026 Security Updates", "InitialReleaseDate": "2026-12-10", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Dec"},
				{"ID": "2026-Nov", "DocumentTitle": "November 2026 Security Updates", "InitialReleaseDate": "2026-11-10", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Nov"},
				{"ID": "2026-Oct", "DocumentTitle": "October 2026 Security Updates", "InitialReleaseDate": "2026-10-10", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Oct"},
				{"ID": "2026-Sep", "DocumentTitle": "September 2026 Security Updates", "InitialReleaseDate": "2026-09-10", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Sep"},
				{"ID": "1999-Sep", "DocumentTitle": "Mariner Release Notes", "InitialReleaseDate": "1999-09-02", "CvrfUrl": sv_URL(r) + "/cvrf/1999-Sep"},
			}})
		case strings.Contains(r.URL.Path, "/cvrf/2026-Dec"):
			_, _ = w.Write([]byte(strings.ReplaceAll(fixture, "2026-Dec", "2026-Dec")))
		case strings.Contains(r.URL.Path, "/cvrf/2026-Nov"):
			_, _ = w.Write([]byte(strings.ReplaceAll(fixture, "CVE-2026-40001", "CVE-2026-40009")))
		default:
			_, _ = w.Write([]byte(fixture))
		}
	}))
	defer sv.Close()

	db := testDB(t)
	state, err := Sync(context.Background(), db, SyncOptions{Months: 2, IndexURL: sv.URL})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if state.Documents != 2 || state.Available != 4 {
		t.Fatalf("documents = %d of %d available", state.Documents, state.Available)
	}
	// The bound must be stated, not silent.
	if len(state.Skipped) != 2 {
		t.Fatalf("skipped = %v, want the two older bundles named", state.Skipped)
	}
	if state.CVE < 2 {
		t.Fatalf("cves = %d", state.CVE)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM msrc_cves`).Scan(&n); err != nil || n < 2 {
		t.Fatalf("stored cves = %d, %v", n, err)
	}
	// The last sync is readable for health reporting.
	last, ok := LastSync(db)
	if !ok || last.Documents != 2 {
		t.Fatalf("last sync = %+v ok=%v", last, ok)
	}
}

// A failed document must not silently look like a successful import of "no vulnerabilities".
func TestSyncRecordsFailedDocuments(t *testing.T) {
	sv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/updates") {
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]string{
				{"ID": "2026-Dec", "DocumentTitle": "December 2026 Security Updates", "CvrfUrl": sv_URL(r) + "/cvrf/broken"},
			}})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer sv.Close()

	db := testDB(t)
	_, err := Sync(context.Background(), db, SyncOptions{Months: 1, IndexURL: sv.URL})
	if err == nil {
		t.Fatal("sync reported success while every document failed")
	}
	last, ok := LastSync(db)
	if !ok || last.Error == "" {
		t.Fatalf("failure was not recorded: %+v", last)
	}
}

// Windows product matching must separate releases and architectures, and must refuse to guess
// when the OS name is not one Microsoft publishes.
func TestWindowsProductMatch(t *testing.T) {
	match, notes := WindowsProductMatch("Windows 11 Pro", "24H2", "amd64")
	if len(notes) != 0 {
		t.Fatalf("notes = %v", notes)
	}
	positives := []string{
		"Windows 11 Version 24H2 for x64-based Systems",
		"Windows 11 Version 24H2 for 64-bit Systems",
	}
	for _, p := range positives {
		if !match(p) {
			t.Fatalf("%q should match a 24H2 x64 host", p)
		}
	}
	negatives := []string{
		"Windows 10 Version 22H2 for x64-based Systems",   // wrong family
		"Windows 11 Version 23H2 for x64-based Systems",   // wrong release
		"Windows 11 Version 24H2 for ARM64-based Systems", // wrong architecture
		"Windows Server 2022",
		"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 Version 24H2 for x64-based Systems",
		"HEVC Video Extensions from Device Manufacturer on Windows 11 Version 24H2 for x64-based Systems",
		"Web Media Extensions on Windows 11 Version 24H2 for x64-based Systems",
	}
	for _, p := range negatives {
		if match(p) {
			t.Fatalf("%q should not match a 24H2 x64 host", p)
		}
	}
	if _, notes := WindowsProductMatch("AcmeOS", "1.0", "amd64"); len(notes) == 0 {
		t.Fatal("an unsupported OS name must produce a coverage note")
	}
	serverMatch, _ := WindowsProductMatch("Windows Server 2022", "21H2", "amd64")
	if !serverMatch("Windows Server 2022") || serverMatch("Windows Server 2025") {
		t.Fatal("server product matching must use the year family, not the client release label")
	}
	legacyMatch, _ := WindowsProductMatch("Windows 8.1 Pro", "6.3", "amd64")
	if !legacyMatch("Windows 8.1 for x64-based Systems") || legacyMatch("Windows 8 for x64-based Systems") {
		t.Fatal("legacy Windows family matching is wrong")
	}
}

func TestDocumentOrderHandlesBothIdForms(t *testing.T) {
	if DocumentOrder("2025-Nov") != 202511 || DocumentOrder("Nov-2025") != 202511 {
		t.Fatalf("orders = %d %d", DocumentOrder("2025-Nov"), DocumentOrder("Nov-2025"))
	}
	if DocumentOrder("Dec-2026") <= DocumentOrder("2025-Apr") {
		t.Fatal("Dec-2026 must sort after 2025-Apr")
	}
	if DocumentOrder("garbage") != 0 || DocumentOrder("2025-Zzz") != 0 {
		t.Fatal("unknown document ids must sort to zero")
	}
}

func TestNormalizeKB(t *testing.T) {
	cases := map[string]string{"5044284": "KB5044284", "KB5044284": "KB5044284", "kb 5044284": "KB5044284", "nope": "", "123": ""}
	for in, want := range cases {
		if got := NormalizeKB(in); got != want {
			t.Fatalf("NormalizeKB(%q) = %q, want %q", in, got, want)
		}
	}
}

func sv_URL(r *http.Request) string { return "http://" + r.Host }

// Legacy caches created before the MSRC tables declared primary keys must be
// migrated in place so document sync upserts do not fail on old installations.
func TestEnsureSchemaMigratesLegacyKeyTables(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE msrc_products(product_id TEXT, name TEXT, family TEXT);
		CREATE TABLE msrc_cves(cve TEXT, title TEXT, severity TEXT, cvss REAL, document TEXT, updated TEXT);
		CREATE TABLE msrc_fixes(cve TEXT, kb TEXT, product_id TEXT, supersedes TEXT, url TEXT, document TEXT);
		CREATE TABLE msrc_sync(id INTEGER, synced_at TEXT, state TEXT);
		INSERT INTO msrc_products VALUES ('p1','Product','');
		INSERT INTO msrc_products VALUES ('p1','Product','');
		INSERT INTO msrc_cves VALUES ('CVE-1','Title','high',8.0,'doc','2026-01-01');
		INSERT INTO msrc_cves VALUES ('CVE-1','Title','high',8.0,'doc','2026-01-01');
	`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema legacy MSRC: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM msrc_products`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("legacy msrc_products = %d, err %v (want 1)", n, err)
	}
	doc := Document{ID: "doc1", CVEs: []CVE{{ID: "CVE-1", Title: "Title", Severity: "high", CVSS: 8.0,
		Fixes: []Fix{{KB: "KB1", ProductID: "p1"}}}}}
	if err := StoreDocumentForTest(db, doc); err != nil {
		t.Fatalf("store document after migration: %v", err)
	}
}

func TestSyncStoresFixedBuildAndSkipsAlreadyImportedHistory(t *testing.T) {
	fetches := map[string]int{}
	sv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/updates") {
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]string{
				{"ID": "2026-Dec", "DocumentTitle": "December 2026 Security Updates", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Dec"},
				{"ID": "2026-Nov", "DocumentTitle": "November 2026 Security Updates", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Nov"},
				{"ID": "2026-Oct", "DocumentTitle": "October 2026 Security Updates", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Oct"},
				{"ID": "2026-Sep", "DocumentTitle": "September 2026 Security Updates", "CvrfUrl": sv_URL(r) + "/cvrf/2026-Sep"},
			}})
			return
		}
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		fetches[id]++
		num := map[string]string{"2026-Dec": "1", "2026-Nov": "2", "2026-Oct": "3", "2026-Sep": "4"}[id]
		body := strings.ReplaceAll(fixture, "2026-Dec", id)
		body = strings.ReplaceAll(body, "CVE-2026-40001", "CVE-2026-9000"+num)
		body = strings.ReplaceAll(body, "CVE-2026-40002", "CVE-2026-9001"+num)
		body = strings.ReplaceAll(body, "5044284", "5044284"+num)
		body = strings.ReplaceAll(body, "5044285", "5044285"+num)
		body = strings.ReplaceAll(body, "<ProductID>12085</ProductID>", "<FixedBuild>10.0.26100.1742</FixedBuild><ProductID>12085</ProductID>")
		_, _ = w.Write([]byte(body))
	}))
	defer sv.Close()
	db := testDB(t)
	state, err := Sync(context.Background(), db, SyncOptions{Months: 4, IndexURL: sv.URL})
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if state.Documents != 4 || state.Stored != 4 {
		t.Fatalf("first sync documents=%d stored=%d", state.Documents, state.Stored)
	}
	var fixed string
	if err := db.QueryRow(`SELECT fixed_build FROM msrc_fixes WHERE fixed_build <> '' LIMIT 1`).Scan(&fixed); err != nil || fixed != "10.0.26100.1742" {
		t.Fatalf("fixed_build = %q err=%v", fixed, err)
	}
	// Second sync refreshes the newest two bundles but reuses older stored documents.
	state2, err := Sync(context.Background(), db, SyncOptions{Months: 4, IndexURL: sv.URL})
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if state2.Documents != 2 || state2.Stored != 4 {
		t.Fatalf("incremental sync documents=%d stored=%d", state2.Documents, state2.Stored)
	}
	if fetches["2026-Oct"] != 1 || fetches["2026-Sep"] != 1 {
		t.Fatalf("older stored documents were re-fetched: %v", fetches)
	}
	if fetches["2026-Dec"] != 2 || fetches["2026-Nov"] != 2 {
		t.Fatalf("newest documents should refresh: %v", fetches)
	}
}

func TestEnsureSchemaAddsFixedBuildToLegacyFixes(t *testing.T) {
	db := testDB(t)
	if _, err := db.Exec(`
		CREATE TABLE msrc_products(product_id TEXT, name TEXT, family TEXT);
		CREATE TABLE msrc_cves(cve TEXT, title TEXT, severity TEXT, cvss REAL, document TEXT, updated TEXT);
		CREATE TABLE msrc_fixes(cve TEXT, kb TEXT, product_id TEXT, supersedes TEXT, url TEXT, document TEXT);
		CREATE TABLE msrc_sync(id INTEGER, synced_at TEXT, state TEXT);
		INSERT INTO msrc_products VALUES ('p1','Windows 11 Version 24H2 for x64-based Systems','Microsoft/Windows');
		INSERT INTO msrc_fixes VALUES ('CVE-1','KB5044284','p1','','','2026-Dec');
	`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(db); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if !tableHasColumn(db, "msrc_fixes", "fixed_build") || !tableHasColumn(db, "msrc_fixes", "restart_required") {
		t.Fatal("legacy msrc_fixes table did not receive additive columns")
	}
	// A stored doc with empty fixed_build is not considered fully ingested, so the
	// next sync refreshes it.
	if storedDocuments(db)["2026-Dec"] {
		t.Fatal("legacy document without FixedBuild must be refreshed")
	}
}

func TestRefreshedDocumentRemovesStaleLowerFixedBuild(t *testing.T) {
	db := testDB(t)
	if err := EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	product := Product{ID: "p1", Name: "Windows 11 Version 23H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}}
	doc := Document{
		ID:       "2025-Nov",
		Products: map[string]Product{"p1": product},
		CVEs: []CVE{{ID: "CVE-2026-50001", Title: "Windows RCE", Severity: "Important", CVSS: 8.8, Fixes: []Fix{{
			ProductID: "p1", ProductName: product.Name, KB: "KB5068865", FixedBuild: "10.0.22631.1000",
		}}}},
	}
	if err := StoreDocumentForTest(db, doc); err != nil {
		t.Fatal(err)
	}
	// The publisher refreshes the same document with a corrected KB/build.
	doc.CVEs[0].Fixes[0].KB = "KB5068866"
	doc.CVEs[0].Fixes[0].FixedBuild = "10.0.22631.2000"
	if err := StoreDocumentForTest(db, doc); err != nil {
		t.Fatal(err)
	}
	var kb, fixed string
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM msrc_fixes WHERE cve = 'CVE-2026-50001'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("refresh left %d fix rows, want 1", count)
	}
	if err := db.QueryRow(`SELECT kb, fixed_build FROM msrc_fixes WHERE cve = 'CVE-2026-50001'`).Scan(&kb, &fixed); err != nil {
		t.Fatal(err)
	}
	if kb != "KB5068866" || fixed != "10.0.22631.2000" {
		t.Fatalf("stale fix survived refresh: kb=%s fixed=%s", kb, fixed)
	}
}

func TestNewerDocumentSupersedesOlderFixRegardlessOfOrder(t *testing.T) {
	product := Product{ID: "p1", Name: "Windows 11 Version 24H2 for x64-based Systems", Family: []string{"Microsoft", "Windows"}}
	makeDoc := func(id, kb, build string) Document {
		return Document{
			ID:       id,
			Products: map[string]Product{"p1": product},
			CVEs: []CVE{{ID: "CVE-2026-50002", Title: "Windows RCE", Severity: "Critical", CVSS: 9.0, Fixes: []Fix{{
				ProductID: "p1", ProductName: product.Name, KB: kb, FixedBuild: build,
			}}}},
		}
	}
	for _, tc := range []struct {
		name  string
		order []Document
	}{
		{"old then new", []Document{makeDoc("2025-Nov", "KB5068865", "10.0.26100.1000"), makeDoc("2025-Dec", "KB5070000", "10.0.26100.2000")}},
		{"new then old", []Document{makeDoc("2025-Dec", "KB5070000", "10.0.26100.2000"), makeDoc("2025-Nov", "KB5068865", "10.0.26100.1000")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			if err := EnsureSchema(db); err != nil {
				t.Fatal(err)
			}
			for _, d := range tc.order {
				if err := StoreDocumentForTest(db, d); err != nil {
					t.Fatal(err)
				}
			}
			var kb, fixed string
			var count int
			if err := db.QueryRow(`SELECT COUNT(*) FROM msrc_fixes WHERE cve = 'CVE-2026-50002'`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("fix rows = %d, want only the newer document", count)
			}
			if err := db.QueryRow(`SELECT kb, fixed_build FROM msrc_fixes WHERE cve = 'CVE-2026-50002'`).Scan(&kb, &fixed); err != nil {
				t.Fatal(err)
			}
			if kb != "KB5070000" || fixed != "10.0.26100.2000" {
				t.Fatalf("authoritative fix = %s %s", kb, fixed)
			}
		})
	}
}
