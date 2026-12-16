package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/inventory"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

func TestTaskDeliveryRecoversOnReconnect(t *testing.T) {
	for _, mode := range []string{"store unavailable", "lost acknowledgement", "wrong acknowledgement"} {
		t.Run(mode, func(t *testing.T) {
			srv, cfg, path := endpointHarness(t)
			task := queueAndClaim(t, srv, cfg)
			var calls atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/agents/checkin" {
					http.Error(w, "temporary", 503)
					return
				}
				if r.URL.Path == "/api/agents/report" && calls.Add(1) == 1 {
					switch mode {
					case "store unavailable":
						http.Error(w, "temporary", 503)
					case "lost acknowledgement":
						rec := httptest.NewRecorder()
						srv.Config.Handler.ServeHTTP(rec, r)
						if rec.Code != 200 {
							t.Errorf("commit: %d %s", rec.Code, rec.Body.String())
						}
						w.WriteHeader(204)
					default:
						io.WriteString(w, `{"accepted":true,"run_id":"wrong"}`)
					}
					return
				}
				srv.Config.Handler.ServeHTTP(w, r)
			}))
			defer proxy.Close()
			cfg.Server = proxy.URL
			if err := agent.SaveConfig(path, cfg); err != nil {
				t.Fatal(err)
			}
			originalScan, originalReady := scanRun, datasetReady
			t.Cleanup(func() { scanRun, datasetReady = originalScan, originalReady })
			datasetReady = func() bool { return true }
			scanRun = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
				opts.Progress(scan.Stage{Name: "discovery", Percent: 5})
				complete := true
				return scan.Result{Report: syntheticReport("SCAN-RECOVERY", &complete, nil)}, nil
			}
			runTask(t.Context(), cfg, task, path)
			q, err := agent.OpenQueue(agent.QueuePath(path))
			if err != nil {
				t.Fatal(err)
			}
			items, err := q.List()
			if err != nil || len(items) != 1 || items[0].TaskID != task.ID || items[0].Attempt != 1 {
				t.Fatalf("expected one recoverable claim, got %d: %v", len(items), err)
			}
			if err := flushPending(path); err != nil || q.Len() != 0 || calls.Load() != 2 {
				t.Fatalf("queue after reconnect: %d, requests %d", q.Len(), calls.Load())
			}
			status, reportID, _ := readTask(t, srv, cfg.AgentID)
			if status != "done" || reportID != "SCAN-RECOVERY" || len(visibleCVEs(t, srv, cfg.Host)) != 1 {
				t.Fatalf("incorrect outcome %s %s", status, reportID)
			}
		})
	}
}

func TestWatcherLockAndEnrollmentIsolation(t *testing.T) {
	_, cfg, path := endpointHarness(t)
	unlock, err := agent.LockConfig(t.Context(), path, "watch", 0)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := agent.LockConfig(t.Context(), path, "watch", 0); err == nil {
		other()
		t.Fatal("two concurrent watchers")
	}
	unlock()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(filepath.Dir(path), "other.json")
	cfg.AgentID = "second"
	cfg.NextSequence = 49
	if err := agent.SaveConfig(custom, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.NextSequence = 0
	cfg.LastIntelPull = time.Now().UTC()
	if err := saveCheckTime(custom, cfg, true); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatal("default enrollment overwritten")
	}
	stored, err := agent.LoadConfig(custom)
	if err != nil || stored.NextSequence != 49 || stored.LastIntelPull.IsZero() {
		t.Fatal("lost sequence or timestamp")
	}
}

func TestRevokedQueueRetainsEvidenceAndReturnsTerminalError(t *testing.T) {
	_, cfg, path := endpointHarness(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"code":"agent_revoked","error":"revoked"}`)
	}))
	defer server.Close()
	cfg.Server = server.URL
	if err := agent.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	q, err := agent.OpenQueue(agent.QueuePath(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.EnqueueDelivery([]byte(`{"report_id":"R"}`), 1, "R", time.Now(), agent.Delivery{AgentID: cfg.AgentID, Server: cfg.Server}); err != nil {
		t.Fatal(err)
	}
	var revoked *agent.RevokedError
	if err := flushPending(path); !errors.As(err, &revoked) || q.Len() != 1 {
		t.Fatalf("revocation lost: %v, evidence=%d", err, q.Len())
	}
}

func TestRejectsHostMismatchBeforeEnrollment(t *testing.T) {
	var sent atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent.Store(true); w.WriteHeader(400) }))
	defer server.Close()
	host, _ := os.Hostname()
	if rc := cmdEnroll([]string{"--config", filepath.Join(t.TempDir(), "local.json"), "--server", server.URL, "--host", host + "-alias", "--enroll-token", "test"}); rc != 3 || sent.Load() {
		t.Fatalf("enrollment attempted with a different hostname: %d", rc)
	}
}

func TestEndpointOfflineInventoryThroughReportReadback(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	server, cfg, path := endpointHarnessForHost(t, host)
	root := t.TempDir()
	for file, contents := range map[string]string{
		"etc/os-release":      "ID=ubuntu\nVERSION_ID=24.04\n",
		"var/lib/dpkg/status": "Package: sample\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n",
	} {
		p := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cache := filepath.Join(t.TempDir(), "cache.db")
	store, err := intel.OpenStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	advisory := intel.Advisory{ID: "UBUNTU-CVE-2026-0001", Source: "Ubuntu", FetchedAt: time.Now().UTC(),
		Affected: []intel.Affected{{Ecosystem: "Ubuntu:24.04:LTS", Name: "sample", Versions: []string{"1.0"}}}}
	if err := store.SaveAdvisories(t.Context(), []intel.Advisory{advisory}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	previous, ready := scanRun, datasetReady
	t.Cleanup(func() { scanRun, datasetReady = previous, ready })
	datasetReady = func() bool { return true }
	scanRun = func(ctx context.Context, opts scan.Options) (scan.Result, error) {
		opts.Root, opts.CachePath, opts.Offline = root, cache, true
		opts.Collectors = []inventory.Collector{&inventory.OSPackageCollector{}}
		return scan.Run(ctx, opts)
	}
	task := queueAndClaim(t, server, cfg)
	runTask(t.Context(), cfg, task, path)
	status, id, note := readTask(t, server, cfg.AgentID)
	cves := visibleCVEs(t, server, host)
	if status != "done" || id == "" || !contains(cves, "CVE-2026-0001") {
		t.Fatalf("task %s report %q note %q findings %v", status, id, note, cves)
	}
}
