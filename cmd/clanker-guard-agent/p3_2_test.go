package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/report"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
)

// A full queue must drain existing unacknowledged reports before the new scan
// result is retried, preserving every report and sequence.
func TestFullQueueDrainsBeforeAcceptingNewReport(t *testing.T) {
	ts, cfg, path := endpointHarness(t)
	q, err := agent.OpenQueue(agent.QueuePath(path))
	if err != nil {
		t.Fatal(err)
	}
	complete := true
	now := time.Now().UTC()
	var oldIDs []string
	for seq := int64(1); ; seq++ {
		id := "SCAN-OLD-" + string(rune('A'+seq-1))
		body, err := report.MarshalJSON(syntheticReport(id, &complete, nil))
		if err != nil {
			t.Fatal(err)
		}
		err = q.EnqueueDelivery(body, seq, id, now, agent.Delivery{AgentID: cfg.AgentID, Server: cfg.Server})
		if errors.Is(err, agent.ErrQueueFull) {
			break
		}
		if err != nil {
			t.Fatalf("fill queue at %d: %v", seq, err)
		}
		oldIDs = append(oldIDs, id)
		if seq > 100 {
			t.Fatal("queue never became full")
		}
	}
	if state := q.State(); !state.Full || state.Depth != len(oldIDs) {
		t.Fatalf("queue state = %+v, want full at %d", state, len(oldIDs))
	}
	cfg.NextSequence = int64(len(oldIDs))
	if err := agent.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	r := &reporting{
		cfg: cfg, configPath: path,
		reporter: agent.NewReporter(agent.New(cfg.Server, cfg.Token)),
	}
	newID := "SCAN-NEW-FULL-QUEUE"
	var stderr strings.Builder
	if got := r.upload(context.Background(), scan.Result{Report: syntheticReport(newID, &complete, nil)}, &stderr); got != newID {
		t.Fatalf("upload = %q, want %q; stderr=%s", got, newID, stderr.String())
	}
	if q.Len() != 0 {
		items, _ := q.List()
		t.Fatalf("queue still has %d items after successful drain: %v", len(items), items)
	}
	// Every existing report and the new result reached the server.
	for _, id := range append(oldIDs, newID) {
		if code, body := dashDo(t, ts.URL, http.MethodGet, "/api/reports/"+id, ""); code != http.StatusOK {
			t.Fatalf("report %s missing (status %d): %s", id, code, body)
		}
	}
}

// When the queue is full and the server still refuses deliveries, the existing
// reports stay queued and the new result is refused with ErrQueueFull.
func TestFullQueueKeepsEvidenceWhenServerUnreachable(t *testing.T) {
	_, cfg, path := endpointHarness(t)
	dead := "http://127.0.0.1:1"
	cfg.Server = dead
	if err := agent.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	q, err := agent.OpenQueue(agent.QueuePath(path))
	if err != nil {
		t.Fatal(err)
	}
	complete := true
	for seq := int64(1); ; seq++ {
		id := "SCAN-KEEP-" + string(rune('A'+seq-1))
		body, _ := report.MarshalJSON(syntheticReport(id, &complete, nil))
		err := q.EnqueueDelivery(body, seq, id, time.Now().UTC(), agent.Delivery{AgentID: cfg.AgentID, Server: dead})
		if errors.Is(err, agent.ErrQueueFull) {
			break
		}
		if err != nil {
			t.Fatalf("fill queue: %v", err)
		}
		if seq > 100 {
			t.Fatal("queue never became full")
		}
	}
	cfg.NextSequence = int64(q.Len())
	if err := agent.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	r := &reporting{cfg: cfg, configPath: path, reporter: agent.NewReporter(agent.New(dead, cfg.Token))}
	if got := r.upload(context.Background(), scan.Result{Report: syntheticReport("SCAN-REFUSED", &complete, nil)}, io.Discard); got != "" {
		t.Fatalf("upload unexpectedly succeeded: %q", got)
	}
	if q.Len() == 0 {
		t.Fatal("unacknowledged reports were evicted")
	}
}

// Status must surface queue depth and the full flag.
func TestStatusIncludesQueueState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	cfg := agent.Config{Server: "https://example.invalid", AgentID: "AGT-Q", Token: "secret", Host: "host"}
	if err := agent.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	q, err := agent.OpenQueue(agent.QueuePath(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; ; i++ {
		err := q.Enqueue([]byte(`{"n":1}`), int64(i), "SCAN", time.Now())
		if errors.Is(err, agent.ErrQueueFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := statusForConfig(cfg, path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Queue.Full || st.Queue.Depth == 0 || st.Queue.MaxEntries == 0 {
		t.Fatalf("status queue = %+v, want full", st.Queue)
	}
	_ = os.RemoveAll(dir)
}
