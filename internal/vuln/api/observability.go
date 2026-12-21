package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

// Small, dependency-free observability surface: request IDs in logs/responses
// and a Prometheus text endpoint with bounded-cardinality HTTP + domain
// metrics. Hostnames and user identifiers are deliberately never labels.
const requestIDHeader = "X-Request-ID"

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

func validRequestID(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func requestIDFor(r *http.Request) string {
	if incoming := strings.TrimSpace(r.Header.Get(requestIDHeader)); validRequestID(incoming) {
		return incoming
	}
	return newRequestID()
}

type httpHistogram struct {
	Buckets []float64
	Counts  []int64
	Count   int64
	Sum     float64
}

type httpMetrics struct {
	mu       sync.Mutex
	requests map[string]int64
	hist     httpHistogram
	total    int64
}

var defaultHTTPBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

func newHTTPMetrics() *httpMetrics {
	return &httpMetrics{
		requests: make(map[string]int64),
		hist:     httpHistogram{Buckets: defaultHTTPBuckets, Counts: make([]int64, len(defaultHTTPBuckets))},
	}
}

func metricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

func statusClass(code int) string {
	if code < 100 || code >= 600 {
		return "other"
	}
	return fmt.Sprintf("%dxx", code/100)
}

func (m *httpMetrics) observe(method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	key := metricMethod(method) + "|" + statusClass(status)
	secs := d.Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[key]++
	m.total++
	m.hist.Count++
	m.hist.Sum += secs
	for i, le := range m.hist.Buckets {
		if secs <= le {
			m.hist.Counts[i]++
		}
	}
}

type metricsSnapshot struct {
	Requests map[string]int64
	Total    int64
	Buckets  []float64
	Counts   []int64
	Count    int64
	Sum      float64
}

func (m *httpMetrics) snapshot() metricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	req := make(map[string]int64, len(m.requests))
	for k, v := range m.requests {
		req[k] = v
	}
	counts := append([]int64(nil), m.hist.Counts...)
	return metricsSnapshot{
		Requests: req, Total: m.total,
		Buckets: append([]float64(nil), m.hist.Buckets...), Counts: counts,
		Count: m.hist.Count, Sum: m.hist.Sum,
	}
}

func promLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func writeMetricHeader(b *strings.Builder, name, help, typ string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func writeGauge(b *strings.Builder, name string, labels map[string]string, value float64) {
	if len(labels) == 0 {
		fmt.Fprintf(b, "%s %s\n", name, strconv.FormatFloat(value, 'f', -1, 64))
		return
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+`="`+promLabel(labels[k])+`"`)
	}
	fmt.Fprintf(b, "%s{%s} %s\n", name, strings.Join(parts, ","), strconv.FormatFloat(value, 'f', -1, 64))
}

func metricFileSize(path string) float64 {
	if path == "" || path == ":memory:" {
		return 0
	}
	if st, err := os.Stat(path); err == nil {
		return float64(st.Size())
	}
	return 0
}

func normalizeSyncSource(source string) string {
	s := strings.ToLower(strings.TrimSpace(source))
	switch s {
	case "kev", "epss", "nvd", "cves", "cpes", "msrc", "osv":
		return s
	case "redhat", "red hat", "rhel", "rhsa":
		return "redhat"
	case "ubuntu", "usn":
		return "ubuntu"
	case "debian":
		return "debian"
	case "suse", "opensuse", "sles":
		return "suse"
	case "alpine", "alma", "almalinux", "rocky", "fedora", "amazon", "oracle":
		return "linux-distro"
	default:
		return "other"
	}
}

// handleOperationalMetrics serves a Prometheus text scrape. Admin-only:
// operational health numbers are not public and the route is excluded from the
// SPA; the response deliberately has no host, user or URL labels.
func (s *Server) handleOperationalMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.opts.Now()
	var b strings.Builder

	writeMetricHeader(&b, "clanker_guard_up", "Server process is serving requests.", "gauge")
	writeGauge(&b, "clanker_guard_up", nil, 1)
	writeMetricHeader(&b, "clanker_guard_uptime_seconds", "Seconds since this server process started.", "gauge")
	writeGauge(&b, "clanker_guard_uptime_seconds", nil, now.Sub(s.started).Seconds())

	if s.metrics != nil {
		snap := s.metrics.snapshot()
		writeMetricHeader(&b, "clanker_guard_http_requests_total", "HTTP requests handled since process start.", "counter")
		keys := make([]string, 0, len(snap.Requests))
		for k := range snap.Requests {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts := strings.SplitN(k, "|", 2)
			writeGauge(&b, "clanker_guard_http_requests_total", map[string]string{"method": parts[0], "status_class": parts[1]}, float64(snap.Requests[k]))
		}
		writeMetricHeader(&b, "clanker_guard_http_request_duration_seconds", "HTTP request latency in seconds.", "histogram")
		for i, le := range snap.Buckets {
			writeGauge(&b, "clanker_guard_http_request_duration_seconds_bucket", map[string]string{"le": strconv.FormatFloat(le, 'f', -1, 64)}, float64(snap.Counts[i]))
		}
		writeGauge(&b, "clanker_guard_http_request_duration_seconds_bucket", map[string]string{"le": "+Inf"}, float64(snap.Count))
		writeGauge(&b, "clanker_guard_http_request_duration_seconds_count", nil, float64(snap.Count))
		writeGauge(&b, "clanker_guard_http_request_duration_seconds_sum", nil, snap.Sum)
	}

	// Fleet gauges (counts only; no hostname labels).
	activeAgents, revokedAgents, onlineAgents := 0, 0, 0
	if s.fleet != nil {
		if agents, err := s.fleet.List(ctx); err == nil {
			for _, a := range agents {
				if a.Revoked {
					revokedAgents++
					continue
				}
				activeAgents++
				if a.Online(now) {
					onlineAgents++
				}
			}
		}
	}
	writeMetricHeader(&b, "clanker_guard_agents", "Enrolled endpoint agents by lifecycle/state.", "gauge")
	writeGauge(&b, "clanker_guard_agents", map[string]string{"state": "active"}, float64(activeAgents))
	writeGauge(&b, "clanker_guard_agents", map[string]string{"state": "revoked"}, float64(revokedAgents))
	writeGauge(&b, "clanker_guard_agents", map[string]string{"state": "online"}, float64(onlineAgents))

	// Scan jobs by bounded status set.
	jobCounts := map[string]int{}
	if s.store != nil {
		if rows, err := s.store.DB().QueryContext(ctx, `SELECT status, COUNT(*) FROM scan_jobs GROUP BY status`); err == nil {
			for rows.Next() {
				var st string
				var n int
				if rows.Scan(&st, &n) == nil {
					jobCounts[st] = n
				}
			}
			rows.Close()
		}
	}
	writeMetricHeader(&b, "clanker_guard_scan_jobs", "Scan jobs by current status.", "gauge")
	for _, st := range []string{intel.JobQueued, intel.JobRunning, intel.JobDone, intel.JobFailed, intel.JobCanceled} {
		writeGauge(&b, "clanker_guard_scan_jobs", map[string]string{"status": st}, float64(jobCounts[st]))
	}

	if s.store != nil {
		var runs int64
		var latest string
		if err := s.store.DB().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(finished_at), '') FROM runs`).Scan(&runs, &latest); err == nil {
			writeMetricHeader(&b, "clanker_guard_runs_total", "Stored assessments.", "gauge")
			writeGauge(&b, "clanker_guard_runs_total", nil, float64(runs))
			if t, err := time.Parse(time.RFC3339, latest); err == nil {
				writeMetricHeader(&b, "clanker_guard_latest_run_timestamp_seconds", "Unix timestamp of the newest stored assessment.", "gauge")
				writeGauge(&b, "clanker_guard_latest_run_timestamp_seconds", nil, float64(t.Unix()))
			}
		}
		derivations := map[string]int{}
		if rows, err := s.store.DB().QueryContext(ctx, `SELECT status, COUNT(*) FROM report_derivations GROUP BY status`); err == nil {
			for rows.Next() {
				var st string
				var n int
				if rows.Scan(&st, &n) == nil {
					derivations[st] = n
				}
			}
			rows.Close()
		}
		writeMetricHeader(&b, "clanker_guard_derivations", "Report derivations by status.", "gauge")
		for _, st := range []string{"pending", "failed", "done"} {
			writeGauge(&b, "clanker_guard_derivations", map[string]string{"status": st}, float64(derivations[st]))
		}

		writeMetricHeader(&b, "clanker_guard_db_size_bytes", "SQLite intelligence database size.", "gauge")
		writeGauge(&b, "clanker_guard_db_size_bytes", nil, metricFileSize(s.opts.CachePath))
		writeMetricHeader(&b, "clanker_guard_db_wal_size_bytes", "SQLite write-ahead log size.", "gauge")
		writeGauge(&b, "clanker_guard_db_wal_size_bytes", nil, metricFileSize(s.opts.CachePath+"-wal"))

		writeMetricHeader(&b, "clanker_guard_intel_records", "Cached vulnerability intelligence records.", "gauge")
		if n, err := s.store.AdvisoryCount(ctx); err == nil {
			writeGauge(&b, "clanker_guard_intel_records", map[string]string{"source": "advisories"}, float64(n))
		}
		if n, err := s.store.KEVCount(ctx); err == nil {
			writeGauge(&b, "clanker_guard_intel_records", map[string]string{"source": "kev"}, float64(n))
		}
		if n, err := s.store.EPSSCount(ctx); err == nil {
			writeGauge(&b, "clanker_guard_intel_records", map[string]string{"source": "epss"}, float64(n))
		}
		if states, err := s.store.SyncStates(ctx); err == nil {
			writeMetricHeader(&b, "clanker_guard_intel_last_sync_timestamp_seconds", "Unix timestamp of the last recorded sync per source.", "gauge")
			latestBySource := map[string]int64{}
			for _, st := range states {
				if st.LastSync.IsZero() {
					continue
				}
				src := normalizeSyncSource(st.Source)
				if ts := st.LastSync.Unix(); ts > latestBySource[src] {
					latestBySource[src] = ts
				}
			}
			for _, src := range sortedStringKeys(latestBySource) {
				writeGauge(&b, "clanker_guard_intel_last_sync_timestamp_seconds", map[string]string{"source": src}, float64(latestBySource[src]))
			}
		}
	}

	// Snapshot state (age/size are gauges; no path exposed).
	s.snapshot.mu.Lock()
	snapPath := s.snapshot.path
	snapBuilt := s.snapshot.builtAt
	snapBuilding := s.snapshot.building
	s.snapshot.mu.Unlock()
	writeMetricHeader(&b, "clanker_guard_intel_snapshot", "Intelligence snapshot state gauges.", "gauge")
	writeGauge(&b, "clanker_guard_intel_snapshot", map[string]string{"state": "building"}, boolFloat(snapBuilding))
	writeMetricHeader(&b, "clanker_guard_intel_snapshot_size_bytes", "Current intelligence snapshot size.", "gauge")
	writeGauge(&b, "clanker_guard_intel_snapshot_size_bytes", nil, metricFileSize(snapPath))
	if !snapBuilt.IsZero() {
		age := now.Sub(snapBuilt).Seconds()
		if age < 0 {
			age = 0
		}
		writeMetricHeader(&b, "clanker_guard_intel_snapshot_age_seconds", "Age of the current intelligence snapshot.", "gauge")
		writeGauge(&b, "clanker_guard_intel_snapshot_age_seconds", nil, age)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func boolFloat(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func sortedStringKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
