package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/improve"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func syntheticReport(host, id string, at time.Time, findings ...findingDoc) (model.RunRecord, []byte) {
	complete := true
	rec := model.RunRecord{
		ID: id, Host: host, StartedAt: at.Add(-time.Minute), FinishedAt: at,
		Complete: &complete, Mode: "local", ToolVersion: "test-1.0",
		FindingCount: len(findings),
		FindingIDs:   make([]string, 0, len(findings)),
	}
	for _, f := range findings {
		rec.FindingIDs = append(rec.FindingIDs, findingFingerprint(f))
		if f.Affected != string(model.ApplicabilityNotAffected) {
			rec.Actionable++
		}
	}
	doc := reportDoc{SchemaVersion: "1.0", ReportID: id}
	doc.Metadata.Host = host
	doc.Metadata.Complete = &complete
	doc.Metadata.StartedAt = rec.StartedAt
	doc.Metadata.FinishedAt = &rec.FinishedAt
	doc.Metadata.ToolVersion = rec.ToolVersion
	doc.Metadata.Mode = rec.Mode
	doc.Inventory.Asset.Hostname = host
	doc.Inventory.Asset.OS = "Ubuntu"
	doc.Inventory.Asset.OSVersion = "22.04"
	doc.Findings = findings
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return rec, raw
}

func testFinding(id string, kev bool, severity, affected, ecosystem, source string, risk float64, fixed string) findingDoc {
	f := findingDoc{
		FindingID: "F-" + id, VulnerabilityID: id, Product: "test/product",
		InstalledVersion: "1.0", Ecosystem: ecosystem, Source: source,
		Affected: affected, ValidationStatus: "version_correlation",
		Confidence: "high", Severity: severity, RiskScore: risk,
		FixedVersion: fixed, CISAKEV: kev, AdvisoryID: id,
	}
	if kev {
		f.KEV = &struct {
			DateAdded  string `json:"date_added"`
			Ransomware string `json:"known_ransomware_use"`
		}{DateAdded: "2026-01-01"}
	}
	return f
}

func TestReadModelProjectsOnIngestAndPaginationContract(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	now := srv.opts.Now()
	recA, rawA := syntheticReport("host-a", "SCAN-A", now,
		testFinding("CVE-2026-0002", true, "critical", "confirmed_applicability", "windows", "NVD", 9.5, "2.0"),
		testFinding("CVE-2026-0001", false, "high", "probable", "windows", "NVD", 7.0, ""),
		testFinding("CVE-2026-0003", false, "low", string(model.ApplicabilityNotAffected), "windows", "NVD", 1.0, "1.5"),
	)
	recA.Actionable = 2
	if err := srv.store.SaveRun(ctx, recA, rawA); err != nil {
		t.Fatal(err)
	}
	recB, rawB := syntheticReport("host-b", "SCAN-B", now.Add(time.Minute),
		testFinding("CVE-2026-0001", false, "high", "probable", "windows", "NVD", 8.0, "1.2"),
	)
	recB.Actionable = 1
	if err := srv.store.SaveRun(ctx, recB, rawB); err != nil {
		t.Fatal(err)
	}
	// Pending is recorded atomically with the run; reading projects it.
	var pending int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_pending`).Scan(&pending); err != nil || pending != 2 {
		t.Fatalf("pending before read = %d err=%v, want 2", pending, err)
	}

	var page vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities?limit=1&offset=0&sort=risk&order=desc", nil, &page); rec.Code != http.StatusOK {
		t.Fatalf("vulnerabilities: %d %s", rec.Code, rec.Body.String())
	}
	if page.Total != 3 || len(page.Items) != 1 || page.Items[0].CVE != "CVE-2026-0002" {
		t.Fatalf("page 1 = total %d items %+v", page.Total, page.Items)
	}
	if page.Facets.KEV != 1 || page.Facets.FixAvailable != 3 {
		t.Fatalf("facets = %+v", page.Facets)
	}
	var notAffected int
	for _, c := range page.Facets.Applicability {
		if c.Key == string(model.ApplicabilityNotAffected) {
			notAffected = c.Count
		}
	}
	if notAffected != 1 {
		t.Fatalf("applicability facets missing not_affected: %+v", page.Facets.Applicability)
	}

	var page2 vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities?limit=1&offset=1&sort=risk", nil, &page2); rec.Code != http.StatusOK {
		t.Fatalf("page 2: %d", rec.Code)
	}
	if len(page2.Items) != 1 || page2.Items[0].Asset != "host-b" || page2.Items[0].CVE != "CVE-2026-0001" {
		t.Fatalf("page 2 = %+v", page2.Items)
	}

	var filtered vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities?severity=high&asset=HOST-A&q=CVE-2026-0001", nil, &filtered); rec.Code != http.StatusOK {
		t.Fatalf("filtered: %d", rec.Code)
	}
	if filtered.Total != 1 || len(filtered.Items) != 1 || filtered.Items[0].Asset != "host-a" {
		t.Fatalf("filtered = %+v", filtered)
	}

	var missing vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities?fix=available&sort=severity&order=asc", nil, &missing); rec.Code != http.StatusOK {
		t.Fatalf("fix filter: %d", rec.Code)
	}
	if missing.Total != 2 || len(missing.Items) != 2 || missing.Items[0].Severity != "high" || missing.Items[1].Severity != "critical" {
		t.Fatalf("fix/severity sort = %+v", missing.Items)
	}

	var assets struct {
		Items []assetRow `json:"items"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/assets", nil, &assets); rec.Code != http.StatusOK {
		t.Fatalf("assets: %d", rec.Code)
	}
	byHost := map[string]assetRow{}
	for _, a := range assets.Items {
		byHost[a.Host] = a
	}
	if byHost["host-a"].Findings != 2 || byHost["host-a"].Critical != 1 || byHost["host-a"].KEV != 1 || byHost["host-b"].Findings != 1 {
		t.Fatalf("asset aggregates wrong: %+v", byHost)
	}

	var detail map[string]any
	if rec := doJSON(t, srv.Handler(), "GET", "/api/assets/host-a", nil, &detail); rec.Code != http.StatusOK {
		t.Fatalf("asset detail: %d", rec.Code)
	}
	if detail["host"] != "host-a" {
		t.Fatalf("asset detail host = %v", detail["host"])
	}

	var meta struct {
		ReadModel readModelStatus `json:"read_model"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/meta", nil, &meta); rec.Code != http.StatusOK {
		t.Fatalf("meta: %d", rec.Code)
	}
	if !meta.ReadModel.Ready || meta.ReadModel.Pending != 0 || meta.ReadModel.Generation == 0 {
		t.Fatalf("read model meta = %+v", meta.ReadModel)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_hosts`).Scan(&pending); err != nil || pending != 2 {
		t.Fatalf("projected hosts = %d err=%v", pending, err)
	}
}

func TestReadModelAnalystOverlayUpdatesSQLViews(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	now := srv.opts.Now()
	rec, raw := syntheticReport("host-a", "SCAN-A", now,
		testFinding("CVE-2026-0001", false, "high", "probable", "windows", "NVD", 7.0, ""),
	)
	if err := srv.store.SaveRun(ctx, rec, raw); err != nil {
		t.Fatal(err)
	}
	var list vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities", nil, &list); rec.Code != http.StatusOK || len(list.Items) != 1 {
		t.Fatalf("baseline list: %d %+v", rec.Code, list)
	}
	id := list.Items[0].ID
	if err := srv.improve.SaveState(ctx, improve.State{
		FindingID: id, Verdict: improve.VerdictFalsePositive,
		Applicability: string(model.ApplicabilityNotAffected),
		Confidence:    "high", Explanation: "vendor fixed", UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	var corrected vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities?applicability=not_affected", nil, &corrected); rec.Code != http.StatusOK {
		t.Fatalf("corrected list: %d %s", rec.Code, rec.Body.String())
	}
	if corrected.Total != 1 || len(corrected.Items) != 1 || corrected.Items[0].Effective != string(model.ApplicabilityNotAffected) {
		t.Fatalf("analyst overlay not reflected in SQL filter: %+v", corrected)
	}
	var assets struct {
		Items []assetRow `json:"items"`
	}
	doJSON(t, srv.Handler(), "GET", "/api/assets", nil, &assets)
	if len(assets.Items) != 1 || assets.Items[0].Findings != 0 || assets.Items[0].Actionable != 0 {
		t.Fatalf("analyst correction must be excluded from asset counts: %+v", assets.Items)
	}
}

func TestReadModelProjectionFailureIsVisibleNotZeros(t *testing.T) {
	srv, _ := newTestServer(t)
	now := srv.opts.Now()
	rec := model.RunRecord{
		ID: "SCAN-BAD", Host: "poisoned-host",
		StartedAt: now, FinishedAt: now,
	}
	recJSON, _ := json.Marshal(rec)
	if _, err := srv.store.DB().Exec(`INSERT INTO runs (id, host, started_at, finished_at, record, report)
		VALUES (?,?,?,?,?,?)`, rec.ID, rec.Host, now.Format(time.RFC3339), now.Format(time.RFC3339), string(recJSON), "not-json"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`INSERT INTO read_model_pending (host, marked_at, reason) VALUES (?,?,?)`,
		rec.Host, now.Format(time.RFC3339), "failure test"); err != nil {
		t.Fatal(err)
	}

	var body apiError
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities", nil, &body); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("lagged read model status = %d body=%s, want 503", rec.Code, rec.Body.String())
	}
	if body.Code != "read_model_lag" || body.Error == "" {
		t.Fatalf("lagged response = %+v", body)
	}
	var assetsBody apiError
	if rec := doJSON(t, srv.Handler(), "GET", "/api/assets", nil, &assetsBody); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("assets with lagged projection = %d %s, want 503", rec.Code, rec.Body.String())
	}
	var meta struct {
		ReadModel readModelStatus `json:"read_model"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/meta", nil, &meta); rec.Code != http.StatusOK {
		t.Fatalf("meta: %d", rec.Code)
	}
	if meta.ReadModel.Ready || meta.ReadModel.Pending < 1 || meta.ReadModel.LastError == "" {
		t.Fatalf("read model status must expose pending failure: %+v", meta.ReadModel)
	}

	// Repair by replacing the corrupt report with valid JSON; the next read
	// projects it and clears the lag.
	_, good := syntheticReport(rec.Host, rec.ID, now, testFinding("CVE-2026-0001", false, "high", "probable", "windows", "NVD", 7.0, ""))
	if _, err := srv.store.DB().Exec(`UPDATE runs SET report = ? WHERE id = ?`, string(good), rec.ID); err != nil {
		t.Fatal(err)
	}
	var list vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities", nil, &list); rec.Code != http.StatusOK {
		t.Fatalf("repaired read = %d %s", rec.Code, rec.Body.String())
	}
	if list.Total != 1 {
		t.Fatalf("repaired total = %d, want 1", list.Total)
	}
}

func TestReadModelConcurrentWritesAndReads(t *testing.T) {
	srv, _ := newTestServer(t)
	now := srv.opts.Now()
	const writers = 20
	var wg sync.WaitGroup
	errCh := make(chan error, writers*4+16)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := fmt.Sprintf("race-host-%02d", i)
			rec, raw := syntheticReport(host, fmt.Sprintf("SCAN-RACE-%02d", i), now.Add(time.Duration(i)*time.Second),
				testFinding(fmt.Sprintf("CVE-2026-1%04d", i), false, "high", "probable", "windows", "NVD", 7.0, "1.1"))
			if err := srv.store.SaveRun(context.Background(), rec, raw); err != nil {
				errCh <- fmt.Errorf("SaveRun %s: %w", host, err)
			}
		}(i)
	}
	for _, path := range []string{"/api/vulnerabilities?limit=25", "/api/assets", "/api/overview", "/api/meta"} {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				req := httptest.NewRequest("GET", path, nil)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					errCh <- fmt.Errorf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
					return
				}
			}
		}(path)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	// Final read must see every committed report and leave no pending backlog.
	var assets struct {
		Items []assetRow `json:"items"`
	}
	if rec := doJSON(t, srv.Handler(), "GET", "/api/assets", nil, &assets); rec.Code != http.StatusOK {
		t.Fatalf("final assets: %d %s", rec.Code, rec.Body.String())
	}
	if len(assets.Items) != writers {
		t.Fatalf("final assets items = %d, want %d", len(assets.Items), writers)
	}
	var pending int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_pending`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending after final read = %d err=%v", pending, err)
	}
}

func TestReadModelBackfillsExistingRunsOnStartup(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "intel.db")
	st, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	rec, raw := syntheticReport("legacy-host", "SCAN-LEGACY", now,
		testFinding("CVE-2026-0001", false, "high", "probable", "windows", "NVD", 7.0, "1.1"))
	if err := st.SaveRun(context.Background(), rec, raw); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		CachePath: cachePath, DisableBackgroundJobs: true, ToolVersion: "test-1.0",
		Now: func() time.Time { return now.Add(time.Hour) },
	})
	if err != nil {
		t.Fatalf("New with existing runs: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	var list vulnListResponse
	if rec := doJSON(t, srv.Handler(), "GET", "/api/vulnerabilities", nil, &list); rec.Code != http.StatusOK {
		t.Fatalf("vulnerabilities: %d %s", rec.Code, rec.Body.String())
	}
	if list.Total != 1 || len(list.Items) != 1 || list.Items[0].Asset != "legacy-host" {
		t.Fatalf("startup backfill list = %+v", list)
	}
	var meta struct {
		ReadModel readModelStatus `json:"read_model"`
	}
	doJSON(t, srv.Handler(), "GET", "/api/meta", nil, &meta)
	if !meta.ReadModel.Ready || meta.ReadModel.Pending != 0 || meta.ReadModel.Generation == 0 {
		t.Fatalf("startup backfill meta = %+v", meta.ReadModel)
	}
}
