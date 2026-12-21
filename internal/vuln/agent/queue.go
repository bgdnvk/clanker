package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Offline report queue.
//
// A scan's result must not be lost because the dashboard was unreachable for a
// minute: the report is spooled to disk, retried in order, and only deleted once
// the server acknowledges it. The queue is bounded in count and bytes so a long
// outage cannot fill the endpoint's disk, and files are 0600 because a report
// contains the host's complete software inventory.
const (
	queueMaxEntries = 25
	queueMaxBytes   = 64 << 20
	queueFilePrefix = "report-"
	queueFileSuffix = ".json"
)

// ErrQueueFull means a new report could not be spooled because the bounded
// pending queue is at capacity. Existing queued reports are never evicted to
// make room: they are unacknowledged evidence and must be drained first.
var ErrQueueFull = errors.New("pending report queue full")

// QueueState reports the bounded queue's current occupancy so status/doctor
// can make backpressure visible instead of silently dropping work.
type QueueState struct {
	Depth      int   `json:"depth"`
	MaxEntries int   `json:"max_entries"`
	Bytes      int64 `json:"bytes"`
	MaxBytes   int64 `json:"max_bytes"`
	Full       bool  `json:"full"`
}

// Delivery identifies the enrollment and task which own a queued result.
// Older standalone queue entries have the zero value.
type Delivery struct {
	AgentID string `json:"agent_id,omitempty"`
	Server  string `json:"server,omitempty"`
	TaskID  string `json:"task_id,omitempty"`
	Attempt int    `json:"attempt,omitempty"`
	Status  string `json:"status,omitempty"`
	Note    string `json:"note,omitempty"`
}

// Queued is one spooled report awaiting upload.
type Queued struct {
	Delivery
	Path       string
	Sequence   int64
	EnqueuedAt time.Time
	Payload    []byte
	ReportID   string
}

type queueEnvelope struct {
	Delivery
	Sequence   int64     `json:"sequence"`
	EnqueuedAt time.Time `json:"enqueued_at"`
	ReportID   string    `json:"report_id"`
	Payload    []byte    `json:"payload"`
}

// Queue is a directory of pending reports.
type Queue struct{ dir string }

// QueuePath is where reports are spooled for a given config file: beside it, so a
// config move takes the queue with it.
func QueuePath(configPath string) string {
	if configPath == "" {
		configPath = ConfigPath()
	}
	dir := filepath.Dir(configPath)
	base := filepath.Base(configPath)
	// The default enrollment keeps the original queue directory, so existing
	// installs keep their spooled reports. Any other enrollment gets its own queue,
	// so two identities that share a directory never share pending records.
	if base == "agent.json" {
		return filepath.Join(dir, "queue")
	}
	return filepath.Join(dir, "queue-"+strings.TrimSuffix(base, filepath.Ext(base)))
}

// OpenQueue creates (if needed) and returns the queue in dir.
func OpenQueue(dir string) (*Queue, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create queue %s: %w", dir, err)
	}
	return &Queue{dir: dir}, nil
}

// Len reports how many reports are waiting.
func (q *Queue) Len() int { return len(q.entries()) }

func (q *Queue) entries() []string {
	items, err := filepath.Glob(filepath.Join(q.dir, queueFilePrefix+"*"+queueFileSuffix))
	if err != nil {
		return nil
	}
	sort.Strings(items) // zero-padded sequence in the name keeps order
	return items
}

// Enqueue spools a report for a legacy local caller. A full queue is refused
// with ErrQueueFull; existing unacknowledged entries are never evicted.
func (q *Queue) Enqueue(payload []byte, sequence int64, reportID string, now time.Time) error {
	return q.EnqueueDelivery(payload, sequence, reportID, now, Delivery{})
}

func (q *Queue) EnqueueDelivery(payload []byte, sequence int64, reportID string, now time.Time, delivery Delivery) error {
	if len(payload) == 0 && !(delivery.TaskID != "" && delivery.Status == "failed") {
		return fmt.Errorf("refusing to queue an empty report")
	}
	if len(payload) > queueMaxBytes {
		return fmt.Errorf("report is %d bytes, over the %d byte queue limit", len(payload), queueMaxBytes)
	}
	env := queueEnvelope{Delivery: delivery, Sequence: sequence, EnqueuedAt: now.UTC(), ReportID: reportID, Payload: payload}
	blob, err := json.Marshal(env)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s%018d%s", queueFilePrefix, sequence, queueFileSuffix)
	final := filepath.Join(q.dir, name)
	entries := q.entries()
	size := int64(len(blob))
	for _, p := range entries {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		size += info.Size()
	}
	if len(entries) >= queueMaxEntries || size > queueMaxBytes {
		return fmt.Errorf("%w: %d entries / %d bytes queued (limits %d entries / %d bytes)",
			ErrQueueFull, len(entries), size-int64(len(blob)), queueMaxEntries, queueMaxBytes)
	}
	return q.write(final, blob)
}

// State reports current queue occupancy without creating or modifying files.
func (q *Queue) State() QueueState {
	items := q.entries()
	var bytes int64
	for _, item := range items {
		if info, err := os.Stat(item); err == nil {
			bytes += info.Size()
		}
	}
	return QueueState{
		Depth: len(items), MaxEntries: queueMaxEntries,
		Bytes: bytes, MaxBytes: queueMaxBytes,
		Full: len(items) >= queueMaxEntries || bytes >= queueMaxBytes,
	}
}

// QueueSummary inspects the pending queue attached to configPath without
// creating it. It is used by `status`, `doctor` and `health`.
func QueueSummary(configPath string) QueueState {
	q := &Queue{dir: QueuePath(configPath)}
	return q.State()
}

// Resequence preserves the position of the item when a restored configuration
// has a lower sequence than the server. Persist before sending the new value.
func (q *Queue) Resequence(item Queued, sequence int64) error {
	blob, err := json.Marshal(queueEnvelope{Delivery: item.Delivery, Sequence: sequence,
		ReportID: item.ReportID, Payload: item.Payload, EnqueuedAt: item.EnqueuedAt})
	if err != nil {
		return err
	}
	return q.write(item.Path, blob)
}

func (q *Queue) write(final string, blob []byte) error {
	tmp, err := os.CreateTemp(q.dir, ".queue-*")
	if err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// List returns the queued reports in upload order.
func (q *Queue) List() ([]Queued, error) {
	out := []Queued{}
	for _, item := range q.entries() {
		raw, err := os.ReadFile(item) // #nosec G304 -- item is a file path inside the agent's own queue directory
		if err != nil {
			return nil, fmt.Errorf("read queued delivery: %w", err)
		}
		var env queueEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			// Retain unreadable evidence outside the retry glob.
			if moveErr := os.Rename(item, item+".corrupt"); moveErr != nil {
				return nil, moveErr
			}
			continue
		}
		out = append(out, Queued{
			Delivery: env.Delivery,
			Path:     item, Sequence: env.Sequence, EnqueuedAt: env.EnqueuedAt,
			Payload: env.Payload, ReportID: env.ReportID,
		})
	}
	return out, nil
}

// Remove deletes an acknowledged entry.
func (q *Queue) Remove(path string) error {
	if !strings.HasPrefix(filepath.Base(path), queueFilePrefix) {
		return fmt.Errorf("refusing to remove %q: not a queued report", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
