package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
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
	// A prioritization feed alone cannot evaluate installed applications.
	st2, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SaveKEV(context.Background(), []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}); err != nil {
		t.Fatal(err)
	}
	st2.Close()
	if present, err := intelDatasetPresentAt(cachePath); err != nil || present {
		t.Fatalf("KEV-only cache: present=%v err=%v, want false", present, err)
	}
	st3, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	ns := nvd.NewStore(st3.DB())
	now := time.Now().UTC()
	for _, status := range []string{"failed", "ok"} {
		seq, err := ns.RecordSyncStart(t.Context(), "cves", "full", time.Time{}, time.Time{}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := ns.RecordSyncFinish(t.Context(), seq, status, 0, 0, 0, 0, "", now); err != nil {
			t.Fatal(err)
		}
		if present, err := intelDatasetPresentAt(cachePath); err != nil || present {
			t.Fatalf("%s history without records: present=%v err=%v", status, present, err)
		}
	}
	if _, _, err := ns.SaveCVEs(t.Context(), []nvd.Record{{ID: "CVE-2026-0001", Status: "Analyzed"}}, now); err != nil {
		t.Fatal(err)
	}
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

func TestRequeueInterruptedRetriesUntilSuccess(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/agents/tasks/requeue" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"error":"temporary"}`)
			return
		}
		fmt.Fprint(w, `{"requeued":1}`)
	}))
	defer srv.Close()
	client := &agent.Client{Server: srv.URL, Token: "agent-token", HTTP: srv.Client()}
	pending := true
	tryRequeueInterrupted(context.Background(), client, &pending)
	if !pending {
		t.Fatal("requeue failure cleared the pending flag")
	}
	tryRequeueInterrupted(context.Background(), client, &pending)
	if pending {
		t.Fatal("successful requeue did not clear the pending flag")
	}
	if calls != 2 {
		t.Fatalf("requeue calls = %d, want 2", calls)
	}
	// Once cleared, no further requests are made.
	tryRequeueInterrupted(context.Background(), client, &pending)
	if calls != 2 {
		t.Fatalf("cleared flag still called requeue: %d", calls)
	}
}
