package scan

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/assess"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/inventory"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

type brokenCollector struct{}

func (brokenCollector) Name() string { return "broken" }

func (brokenCollector) Collect(context.Context, inventory.Options) ([]model.Package, error) {
	return nil, errors.New("inventory read failed")
}

func TestPartialInventoryKeepsFindingsAndFailsExit(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache.db")
	seedCache(t, cache)
	res, err := Run(t.Context(), Options{
		Root: fixtureRoot(t, true), Offline: true, CachePath: cache, SkipRender: true,
		Collectors: []inventory.Collector{&inventory.OSPackageCollector{}, brokenCollector{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.Findings) != 1 || !res.Incomplete || res.ExitCode != 4 ||
		res.Report.Metadata.Complete == nil || *res.Report.Metadata.Complete {
		t.Fatalf("partial run lost evidence or reported success: %+v", res)
	}
	st, err := intel.OpenStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.ListRuns(t.Context(), 1)
	if err != nil || len(rows) != 1 || !rows[0].Incomplete || len(rows[0].IncompleteReasons) == 0 {
		t.Fatalf("history lost coverage: %+v %v", rows, err)
	}
}

func TestApplicationDataCannotCoverMissingPackageFeed(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "intel.db")
	seedNVDCache(t, cache)
	res, err := Run(t.Context(), Options{
		Root: fixtureRoot(t, true), Offline: true, CachePath: cache, SkipRender: true,
		Collectors: []inventory.Collector{&inventory.OSPackageCollector{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Incomplete || res.ExitCode != 4 || len(res.Report.Metadata.IncompleteReasons) == 0 {
		t.Fatalf("missing package feed was considered clean: %+v", res.Report.Metadata)
	}
}

func TestFailedHistoryWriteCannotReturnSuccess(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache.db")
	seedCache(t, cache)
	store, err := intel.OpenStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.DB().Exec("CREATE TRIGGER no_history BEFORE INSERT ON runs BEGIN SELECT RAISE(ABORT,'unavailable'); END")
	store.Close()
	if err != nil {
		t.Fatal(err)
	}
	result, err := Run(t.Context(), Options{Root: fixtureRoot(t, true), CachePath: cache, Offline: true, SkipRender: true, Collectors: []inventory.Collector{&inventory.OSPackageCollector{}}})
	if err == nil || result.ExitCode != 4 || !result.Incomplete || len(result.Report.Findings) == 0 {
		t.Fatalf("storage failure: %+v %v", result, err)
	}
}

func TestCoverageNotCoveredReportsSkippedProEntitlement(t *testing.T) {
	out := notCovered(assess.Stats{ProSkippedAdvisories: 2})
	if len(out) != 1 || !strings.Contains(out[0], "Ubuntu Pro/ESM") || !strings.Contains(out[0], "2") {
		t.Fatalf("notCovered = %v, want a Pro/ESM coverage gap", out)
	}
}
