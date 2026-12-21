package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestQueueRoundTripKeepsOrderAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q, err := OpenQueue(dir)
	if err != nil {
		t.Fatalf("OpenQueue: %v", err)
	}
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for i, id := range []string{"SCAN-A", "SCAN-B", "SCAN-C"} {
		if err := q.Enqueue([]byte(`{"report_id":"`+id+`"}`), int64(i+1), id, now); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
	}
	if q.Len() != 3 {
		t.Fatalf("Len = %d", q.Len())
	}
	items, err := q.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0].ReportID != "SCAN-A" || items[2].ReportID != "SCAN-C" {
		t.Fatalf("order = %v", []string{items[0].ReportID, items[1].ReportID, items[2].ReportID})
	}
	if items[1].Sequence != 2 {
		t.Fatalf("sequence = %d", items[1].Sequence)
	}
	// A queued report is the host's software inventory: 0600, never world readable.
	info, err := os.Stat(items[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o600 {
		t.Fatalf("queue file mode = %o, want 600", perm)
	}
	if err := q.Remove(items[0].Path); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if q.Len() != 2 {
		t.Fatalf("Len after remove = %d", q.Len())
	}
}

func TestQueueIsBoundedWithoutEvictingUnacknowledgedReports(t *testing.T) {
	q, err := OpenQueue(filepath.Join(t.TempDir(), "queue"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 1; i <= queueMaxEntries; i++ {
		if err := q.Enqueue([]byte(`{"n":`+string(rune('0'+i%10))+`}`), int64(i), "SCAN", now); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	if state := q.State(); !state.Full || state.Depth != queueMaxEntries {
		t.Fatalf("queue state = %+v, want full at %d entries", state, queueMaxEntries)
	}
	// The next enqueue is refused; nothing already queued is evicted.
	if err := q.Enqueue([]byte(`{"n":9}`), int64(queueMaxEntries+1), "SCAN-NEW", now); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("full queue error = %v, want ErrQueueFull", err)
	}
	items, err := q.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != queueMaxEntries {
		t.Fatalf("queue depth = %d, want %d", len(items), queueMaxEntries)
	}
	if items[0].Sequence != 1 || items[len(items)-1].Sequence != int64(queueMaxEntries) {
		t.Fatalf("queued evidence changed: first=%d last=%d", items[0].Sequence, items[len(items)-1].Sequence)
	}
	if err := q.Remove(items[0].Path); err != nil {
		t.Fatal(err)
	}
	if state := q.State(); state.Full {
		t.Fatalf("queue still full after acknowledgement: %+v", state)
	}
	if err := q.Enqueue([]byte(`{"n":9}`), int64(queueMaxEntries+1), "SCAN-NEW", now); err != nil {
		t.Fatalf("enqueue after drain: %v", err)
	}
}

func TestQueueRejectsEmptyAndHandlesCorruptEntries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q, err := OpenQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(nil, 1, "SCAN", time.Now()); err == nil {
		t.Fatal("an empty report must not be queued")
	}
	// A truncated file from a crash must be skipped, not block the queue.
	if err := os.WriteFile(filepath.Join(dir, "report-000000000000000009.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := q.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("corrupt entry survived List: %v", items)
	}
	if _, err := os.Stat(filepath.Join(dir, "report-000000000000000009.json.corrupt")); err != nil {
		t.Fatal("corrupt evidence was lost", err)
	}
	// Remove refuses paths that are not queue files.
	if err := q.Remove(filepath.Join(dir, "..", "agent.json")); err == nil {
		t.Fatal("Remove accepted a path outside the queue")
	}
}
