package assess

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func testPyPIAdvisory(fixed string, modified time.Time, fetched time.Time) intel.Advisory {
	return intel.Advisory{
		ID:        "GHSA-test-refresh",
		Source:    "GitHub",
		Aliases:   []string{"CVE-2026-0001"},
		Modified:  modified,
		FetchedAt: fetched,
		Affected: []intel.Affected{{
			Ecosystem: "PyPI",
			Name:      "demo",
			Ranges: []intel.Range{{
				Type:   "ECOSYSTEM",
				Events: []intel.Event{{Introduced: "0"}, {Fixed: fixed}},
			}},
		}},
	}
}

func osvRefreshServer(t *testing.T, modified, fixed string, failFetch bool, fetchCalls *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			fmt.Fprintf(w, `{"results":[{"vulns":[{"id":"GHSA-test-refresh","modified":%q}]}]}`, modified)
		case "/v1/vulns/GHSA-test-refresh":
			fetchCalls.Add(1)
			if failFetch {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, `{"error":"upstream unavailable"}`)
				return
			}
			fmt.Fprintf(w, `{"id":"GHSA-test-refresh","aliases":["CVE-2026-0001"],"modified":%q,"affected":[{"package":{"ecosystem":"PyPI","name":"demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, modified, fixed)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestOSVCacheRefreshesWhenUpstreamModifiedIsNewer(t *testing.T) {
	ctx := context.Background()
	store, err := intel.OpenStore(t.TempDir() + "/intel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	old := testPyPIAdvisory("2.0.0", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), now.Add(-time.Hour))
	if err := store.SaveAdvisories(ctx, []intel.Advisory{old}); err != nil {
		t.Fatal(err)
	}
	// Installed 1.5 is affected by the old fixed=2.0.0 but NOT by the upstream
	// fixed=1.0.0 revision; the refreshed verdict must be not affected.
	var calls atomic.Int32
	srv := osvRefreshServer(t, "2026-01-02T00:00:00Z", "1.0.0", false, &calls)
	defer srv.Close()
	e := &Engine{
		Store: store, Online: true, Now: func() time.Time { return now },
		Concurrency: 1,
		OSV:         &intel.OSVClient{BaseURL: srv.URL, HTTP: srv.Client(), MaxBatch: 10},
	}
	inv := model.Inventory{Asset: model.Asset{Hostname: "h"}, Packages: []model.Package{pypiPkg("demo", "1.5")}}
	res, err := e.Assess(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("fetch calls = %d, want 1 because upstream Modified is newer", calls.Load())
	}
	if len(res.Findings) != 0 {
		t.Fatalf("new advisory fixed 1.0.0 should clear installed 1.5, got %+v", res.Findings)
	}
	cached, ok, err := store.AdvisoryByID(ctx, "GHSA-test-refresh")
	if err != nil || !ok {
		t.Fatalf("re-read cache: ok=%v err=%v", ok, err)
	}
	if len(cached.Affected) != 1 || len(cached.Affected[0].Ranges) != 1 ||
		len(cached.Affected[0].Ranges[0].Events) != 2 ||
		cached.Affected[0].Ranges[0].Events[1].Fixed != "1.0.0" {
		t.Fatalf("cache was not replaced with upstream revision: %+v", cached)
	}
}

func TestOSVCacheRefreshChangesVerdictToVulnerable(t *testing.T) {
	ctx := context.Background()
	store, err := intel.OpenStore(t.TempDir() + "/intel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	old := testPyPIAdvisory("1.0.0", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), now.Add(-time.Hour))
	if err := store.SaveAdvisories(ctx, []intel.Advisory{old}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := osvRefreshServer(t, "2026-01-02T00:00:00Z", "3.0.0", false, &calls)
	defer srv.Close()
	e := &Engine{
		Store: store, Online: true, Now: func() time.Time { return now }, Concurrency: 1,
		OSV: &intel.OSVClient{BaseURL: srv.URL, HTTP: srv.Client(), MaxBatch: 10},
	}
	inv := model.Inventory{Asset: model.Asset{Hostname: "h"}, Packages: []model.Package{pypiPkg("demo", "2.5")}}
	res, err := e.Assess(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || len(res.Findings) != 1 {
		t.Fatalf("fetches=%d findings=%d, want refreshed vulnerability for 2.5", calls.Load(), len(res.Findings))
	}
	if res.Findings[0].VulnerabilityID != "CVE-2026-0001" {
		t.Fatalf("finding = %+v", res.Findings[0])
	}
}

func TestOSVCacheUnchangedRevisionUsesCacheWithoutFetch(t *testing.T) {
	ctx := context.Background()
	store, err := intel.OpenStore(t.TempDir() + "/intel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	modified := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	cachedAdv := testPyPIAdvisory("2.0.0", modified, now.Add(-time.Hour))
	if err := store.SaveAdvisories(ctx, []intel.Advisory{cachedAdv}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := osvRefreshServer(t, "2026-01-02T00:00:00Z", "9.9.9", false, &calls)
	defer srv.Close()
	e := &Engine{
		Store: store, Online: true, Now: func() time.Time { return now }, Concurrency: 1,
		OSV: &intel.OSVClient{BaseURL: srv.URL, HTTP: srv.Client(), MaxBatch: 10},
	}
	inv := model.Inventory{Asset: model.Asset{Hostname: "h"}, Packages: []model.Package{pypiPkg("demo", "1.5")}}
	res, err := e.Assess(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("unchanged revision fetched %d times, want cache hit", calls.Load())
	}
	if len(res.Findings) != 1 {
		t.Fatalf("cached verdict should remain affected, findings=%+v", res.Findings)
	}
}

func TestOSVCacheExpiredTTLRefetches(t *testing.T) {
	ctx := context.Background()
	store, err := intel.OpenStore(t.TempDir() + "/intel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	modified := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	old := testPyPIAdvisory("2.0.0", modified, now.Add(-2*time.Hour))
	if err := store.SaveAdvisories(ctx, []intel.Advisory{old}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := osvRefreshServer(t, "2026-01-02T00:00:00Z", "2.0.0", false, &calls)
	defer srv.Close()
	e := &Engine{
		Store: store, Online: true, Now: func() time.Time { return now }, Concurrency: 1,
		AdvisoryCacheTTL: time.Hour,
		OSV:              &intel.OSVClient{BaseURL: srv.URL, HTTP: srv.Client(), MaxBatch: 10},
	}
	inv := model.Inventory{Asset: model.Asset{Hostname: "h"}, Packages: []model.Package{pypiPkg("demo", "1.5")}}
	if _, err := e.Assess(ctx, inv); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expired TTL must trigger refresh, fetch calls=%d", calls.Load())
	}
}

func TestOSVFetchFailureUsesCachedRevisionWithExplicitWarning(t *testing.T) {
	ctx := context.Background()
	store, err := intel.OpenStore(t.TempDir() + "/intel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	old := testPyPIAdvisory("2.0.0", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), now.Add(-time.Hour))
	if err := store.SaveAdvisories(ctx, []intel.Advisory{old}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := osvRefreshServer(t, "2026-01-02T00:00:00Z", "3.0.0", true, &calls)
	defer srv.Close()
	e := &Engine{
		Store: store, Online: true, Now: func() time.Time { return now }, Concurrency: 1,
		OSV: &intel.OSVClient{BaseURL: srv.URL, HTTP: srv.Client(), MaxBatch: 10},
	}
	inv := model.Inventory{Asset: model.Asset{Hostname: "h"}, Packages: []model.Package{pypiPkg("demo", "1.5")}}
	res, err := e.Assess(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected refresh attempt, calls=%d", calls.Load())
	}
	if len(res.Findings) != 1 {
		t.Fatalf("cached copy should still produce its view of the verdict, findings=%+v", res.Findings)
	}
	if len(res.Stats.AdvisoryWarnings) == 0 {
		t.Fatal("stale cached fallback must record an advisory warning")
	}
	joined := strings.Join(res.Stats.AdvisoryWarnings, "\n") + "\n" + strings.Join(res.Stats.Errors, "\n")
	if !strings.Contains(joined, "GHSA-test-refresh") || !strings.Contains(joined, "stale or unverified") {
		t.Fatalf("warning does not identify stale advisory: %s", joined)
	}
}
