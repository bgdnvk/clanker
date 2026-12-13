package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

// TestShouldPullIntel pins the rescue behaviour: an enrolled endpoint with no
// local intelligence dataset must pull the verified snapshot even when the
// operator did not opt into periodic refreshes. Without it every scan matches
// against nothing and reports zero findings.
func TestShouldPullIntel(t *testing.T) {
	cases := []struct {
		name    string
		cfg     agent.Config
		present bool
		want    bool
	}{
		{name: "opt-in with cache", cfg: agent.Config{PullIntel: true}, present: true, want: true},
		{name: "opt-in without cache", cfg: agent.Config{PullIntel: true}, present: false, want: true},
		{name: "no opt-in with cache", cfg: agent.Config{PullIntel: false}, present: true, want: false},
		{name: "no opt-in without cache (rescue)", cfg: agent.Config{PullIntel: false}, present: false, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldPullIntel(tc.cfg, tc.present); got != tc.want {
				t.Fatalf("shouldPullIntel = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestIntelDatasetPresentDistinguishesDataFromFile pins the rescue fix: the
// cache file existing is not enough — a scan creates an empty cache database,
// and the watcher must keep rescue-pulling until real intelligence lands.
func TestIntelDatasetPresentDistinguishesDataFromFile(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "intel.db")

	// No file at all: missing.
	if present, err := intelDatasetPresentAt(cachePath); err != nil || present {
		t.Fatalf("no file: present=%v err=%v, want false", present, err)
	}
	// An empty cache database (what a first scan leaves behind): still missing.
	st, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if present, err := intelDatasetPresentAt(cachePath); err != nil || present {
		t.Fatalf("empty cache file: present=%v err=%v, want false", present, err)
	}
	// Real intelligence: present.
	st2, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SaveKEV(context.Background(), []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}); err != nil {
		t.Fatal(err)
	}
	st2.Close()
	if present, err := intelDatasetPresentAt(cachePath); err != nil || !present {
		t.Fatalf("seeded cache: present=%v err=%v, want true", present, err)
	}
}

// TestIntelRefreshDuePinsDatasetAwareness pins the second half of the rescue
// fix: a fresh cache FILE with no dataset must still trigger a pull, and a
// pull that failed earlier today must be retried while the dataset is missing.
func TestIntelRefreshDuePinsDatasetAwareness(t *testing.T) {
	now := time.Now()
	freshFile := 1 * time.Hour
	staleFile := 8 * 24 * time.Hour
	cases := []struct {
		name    string
		cfg     agent.Config
		exists  bool
		age     time.Duration
		present bool
		want    bool
	}{
		{"dataset fresh, never pulled", agent.Config{}, true, freshFile, true, false},
		{"dataset fresh, pulled recently", agent.Config{LastIntelPull: now.Add(-1 * time.Hour)}, true, freshFile, true, false},
		{"dataset stale, never pulled", agent.Config{}, true, staleFile, true, true},
		{"dataset stale, pulled long ago", agent.Config{LastIntelPull: now.Add(-48 * time.Hour)}, true, staleFile, true, true},
		// The regression: an empty cache file from a first scan is not data.
		{"empty file, never pulled", agent.Config{}, true, freshFile, false, true},
		{"empty file, failed pull earlier today", agent.Config{LastIntelPull: now.Add(-1 * time.Hour)}, true, freshFile, false, true},
		{"no file at all", agent.Config{}, false, 0, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := intelRefreshDue(tc.cfg, tc.exists, tc.age, tc.present, now); got != tc.want {
				t.Fatalf("intelRefreshDue = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestTaskDeadlineIsBounded: the watcher bounds each task so a hung scan or
// download cannot stop the endpoint from claiming new work.
func TestTaskDeadlineIsBounded(t *testing.T) {
	if maxTaskDuration <= 0 {
		t.Fatal("a task must have a deadline")
	}
	if maxTaskDuration > 4*time.Hour {
		t.Fatalf("task deadline %s is too long to protect the loop", maxTaskDuration)
	}
}
