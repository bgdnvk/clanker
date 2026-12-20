package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type loadServer struct {
	*Server
	baseURL string
	http    *httptest.Server
}

func newLoadServer(t *testing.T) *loadServer {
	t.Helper()
	srv, err := New(Options{
		CachePath:             t.TempDir() + "/intel.db",
		DisableBackgroundJobs: true,
		ToolVersion:           "loadtest",
		Now: func() time.Time {
			return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		srv.Close()
	})
	return &loadServer{Server: srv, baseURL: ts.URL, http: ts}
}

func seedSyntheticFleet(t *testing.T, srv *loadServer, endpoints, findingsPer int) (int, time.Duration) {
	t.Helper()
	ctx := context.Background()
	start := time.Now()
	totalFindings := 0
	for i := 0; i < endpoints; i++ {
		host := fmt.Sprintf("host-%05d", i)
		findings := make([]findingDoc, 0, findingsPer)
		for j := 0; j < findingsPer; j++ {
			sev := []string{"critical", "high", "medium", "low"}[j%4]
			kev := j == 0
			affected := "confirmed_applicability"
			if j == 3 {
				affected = "needs_investigation"
			}
			f := testFinding(fmt.Sprintf("CVE-2026-%05d-%05d", i, j), kev, sev, affected, "windows", "NVD", 9.0-float64(j)*0.5, "2.0")
			f.Product = fmt.Sprintf("vendor%02d/product%02d", i%50, j%10)
			findings = append(findings, f)
		}
		rec, raw := syntheticReport(host, fmt.Sprintf("SCAN-%05d", i), srv.opts.Now().Add(time.Duration(i)*time.Second), findings...)
		if err := srv.store.SaveRun(ctx, rec, raw); err != nil {
			t.Fatalf("SaveRun %s: %v", host, err)
		}
		totalFindings += len(findings)
	}
	return totalFindings, time.Since(start)
}

func measureHTTP(t *testing.T, baseURL string, path string, samples int) (p50, p95 time.Duration, lastErr error) {
	t.Helper()
	client := &http.Client{Timeout: 120 * time.Second}
	durations := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		resp, err := client.Get(baseURL + path)
		if err != nil {
			return 0, 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, 0, fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
		}
		durations = append(durations, time.Since(start))
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	idx := func(p float64) int {
		n := int(float64(len(durations))*p + 0.999999)
		if n < 1 {
			n = 1
		}
		if n > len(durations) {
			n = len(durations)
		}
		return n - 1
	}
	return durations[idx(0.5)], durations[idx(0.95)], nil
}

func percentileMs(d time.Duration) string {
	return fmt.Sprintf("%.1f", float64(d.Microseconds())/1000.0)
}

func appendLoadReport(line string) {
	out := os.Getenv("CLANKER_GUARD_LOAD_REPORT")
	if out == "" {
		return
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintln(f, line)
}

// TestReadModelScale is the published 10 / 100 / 1,000 / 10,000 endpoint
// harness. It is opt-in because building and projecting 10k reports takes
// meaningful time. Run with scripts/loadtest-read-model.sh.
func TestReadModelScale(t *testing.T) {
	if os.Getenv("CLANKER_GUARD_LOAD_TEST") != "1" {
		t.Skip("set CLANKER_GUARD_LOAD_TEST=1 (or run scripts/loadtest-read-model.sh) to run the fleet scale harness")
	}
	raw := strings.TrimSpace(os.Getenv("CLANKER_GUARD_LOAD_SIZES"))
	if raw == "" {
		raw = "10,100,1000,10000"
	}
	findingsPer := 10
	if v, err := strconv.Atoi(os.Getenv("CLANKER_GUARD_LOAD_FINDINGS")); err == nil && v > 0 {
		findingsPer = v
	}
	samples := 5
	if v, err := strconv.Atoi(os.Getenv("CLANKER_GUARD_LOAD_SAMPLES")); err == nil && v > 0 {
		samples = v
	}
	stdout := t.Output()
	for _, field := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n <= 0 {
			t.Fatalf("invalid size %q", field)
		}
		t.Run(fmt.Sprintf("endpoints_%d", n), func(t *testing.T) {
			srv := newLoadServer(t)
			totalFindings, ingest := seedSyntheticFleet(t, srv, n, findingsPer)
			projectStart := time.Now()
			if err := srv.ensureReadModel(context.Background()); err != nil {
				t.Fatalf("projection: %v", err)
			}
			project := time.Since(projectStart)
			var hosts, findings, pending int
			_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_hosts`).Scan(&hosts)
			_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_findings`).Scan(&findings)
			_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM read_model_pending`).Scan(&pending)
			if hosts != n || pending != 0 || findings != totalFindings {
				t.Fatalf("projection counts hosts=%d findings=%d pending=%d, want hosts=%d findings=%d pending=0",
					hosts, findings, pending, n, totalFindings)
			}
			var id string
			_ = srv.store.DB().QueryRow(`SELECT id FROM read_model_findings LIMIT 1`).Scan(&id)
			paths := []struct {
				name string
				path string
			}{
				{"overview", "/api/overview"},
				{"assets", "/api/assets"},
				{"vulnerabilities", "/api/vulnerabilities?limit=50&sort=risk"},
				{"vulns_filtered_page", "/api/vulnerabilities?severity=high&limit=50&offset=100"},
				{"asset_detail", "/api/assets/host-00000"},
				{"finding_detail", "/api/vulnerabilities/" + id},
			}
			line := fmt.Sprintf("SCALE endpoints=%d findings=%d ingest_ms=%d project_ms=%d", n, totalFindings, ingest.Milliseconds(), project.Milliseconds())
			for _, p := range paths {
				p50, p95, err := measureHTTP(t, srv.baseURL, p.path, samples)
				if err != nil {
					t.Fatalf("%s: %v", p.name, err)
				}
				// Agreed SLO envelope for the materialized read model: <1s at
				// 1,000 endpoints and <2s at 10,000 endpoints, all read paths.
				limit := 2000 * time.Millisecond
				if n <= 1000 {
					limit = 1000 * time.Millisecond
				}
				if p95 > limit {
					t.Fatalf("%s p95=%s exceeds SLO %s at %d endpoints", p.name, p95, limit, n)
				}
				line += fmt.Sprintf(" %s_p50=%sms %s_p95=%sms", p.name, percentileMs(p50), p.name, percentileMs(p95))
			}
			fmt.Fprintln(stdout, line)
			appendLoadReport(line)
		})
	}
}

func BenchmarkReadModelVulnerabilityQuery(b *testing.B) {
	// Keep the benchmark small enough for routine runs; the scale harness above
	// measures the actual 10k path.
	srv, err := New(Options{CachePath: b.TempDir() + "/intel.db", DisableBackgroundJobs: true, ToolVersion: "bench"})
	if err != nil {
		b.Fatal(err)
	}
	defer srv.Close()
	srv.bgCancel()
	// Build a synthetic projection directly for query benchmarking.
	ctx := context.Background()
	tx, _ := srv.store.DB().BeginTx(ctx, nil)
	for i := 0; i < 1000; i++ {
		host := fmt.Sprintf("host-%04d", i)
		if _, err := tx.ExecContext(ctx, `INSERT INTO read_model_hosts
			(host, report_id, started_at, finished_at, summary_json, updated_at)
			VALUES (?,?,?,?,?,?)`, host, "SCAN-"+host, "2026-12-19T12:00:00Z", "2026-12-19T12:00:00Z",
			`{"Host":"`+host+`","Asset":{"hostname":"`+host+`"}}`, "2026-12-19T12:00:00Z"); err != nil {
			b.Fatal(err)
		}
		for j := 0; j < 5; j++ {
			id := fmt.Sprintf("%s-%d", host, j)
			sev := []string{"critical", "high", "medium", "low"}[j%4]
			raw, _ := jsonMarshal(map[string]any{
				"id": id, "asset": host, "cve": fmt.Sprintf("CVE-2026-%05d", i*5+j),
				"severity": sev, "affected": "confirmed_applicability", "risk_score": 5.0 + float64(j),
				"fixed_version": "2.0",
			})
			if _, err := tx.ExecContext(ctx, `INSERT INTO read_model_findings
				(id, host, report_id, cve, asset, severity, affected, effective, category, risk_score, fixed_version, search_text, row_json)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, host, "SCAN-"+host, fmt.Sprintf("CVE-2026-%05d", i*5+j), host,
				sev, "confirmed_applicability", "confirmed_applicability", "application", 5.0+float64(j), "2.0", id, string(raw)); err != nil {
				b.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{Timeout: 30 * time.Second}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Get(ts.URL + "/api/vulnerabilities?severity=high&limit=50&sort=risk")
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			b.Fatalf("status %d", resp.StatusCode)
		}
	}
}

func jsonMarshal(v any) ([]byte, error) {
	// tiny wrapper so the benchmark file does not need to duplicate imports
	// beyond the production path.
	return json.Marshal(v)
}

// TestAgentFleetSteadyState measures enrollment plus a check-in and claim
// round-trip for every synthetic agent over real HTTP and SQLite. It exercises
// the single-writer path under concurrency; it does not hold 10k long-poll
// claim connections (wait=0, no work) — that held-connection test remains a
// documented next capacity gate.
func TestAgentFleetSteadyState(t *testing.T) {
	if os.Getenv("CLANKER_GUARD_LOAD_TEST") != "1" {
		t.Skip("set CLANKER_GUARD_LOAD_TEST=1 (or run scripts/loadtest-read-model.sh) to run the agent fleet harness")
	}
	n := 10000
	if v, err := strconv.Atoi(os.Getenv("CLANKER_GUARD_AGENT_LOAD_AGENTS")); err == nil && v > 0 {
		n = v
	}
	workers := 64
	if v, err := strconv.Atoi(os.Getenv("CLANKER_GUARD_AGENT_LOAD_WORKERS")); err == nil && v > 0 {
		workers = v
	}
	srv := newLoadServer(t)
	ctx := context.Background()
	start := time.Now()
	tokens := make([]string, n)
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("agent-%05d", i)
		_, token, err := srv.fleet.Enroll(ctx, host, "Linux", "loadtest", "")
		if err != nil {
			t.Fatalf("enroll %s: %v", host, err)
		}
		tokens[i] = token
	}
	enrollDur := time.Since(start)

	client := &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        workers * 4,
			MaxIdleConnsPerHost: workers * 4,
			MaxConnsPerHost:     workers * 4,
		},
	}
	type sample struct {
		kind string
		d    time.Duration
	}
	samples := make(chan sample, n*4)
	errCh := make(chan error, workers)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				do := func(kind, method, url string, body io.Reader) bool {
					req, err := http.NewRequest(method, url, body)
					if err != nil {
						errCh <- err
						return false
					}
					req.Header.Set("Authorization", "Bearer "+tokens[i])
					if body != nil {
						req.Header.Set("Content-Type", "application/json")
					}
					t0 := time.Now()
					resp, err := client.Do(req)
					if err != nil {
						errCh <- fmt.Errorf("%s agent %d: %w", kind, i, err)
						return false
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					samples <- sample{kind: kind, d: time.Since(t0)}
					if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
						errCh <- fmt.Errorf("%s agent %d: status %d", kind, i, resp.StatusCode)
						return false
					}
					return true
				}
				if !do("checkin", http.MethodPost, srv.baseURL+"/api/agents/checkin", strings.NewReader(`{"state":"idle","phase":"idle","percent":100,"message":"watching"}`)) {
					continue
				}
				do("claim", http.MethodPost, srv.baseURL+"/api/agents/tasks/claim?wait=0", nil)
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	close(samples)
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	byKind := map[string][]time.Duration{}
	for s := range samples {
		byKind[s.kind] = append(byKind[s.kind], s.d)
	}
	stat := func(kind string) (time.Duration, time.Duration) {
		ds := byKind[kind]
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		if len(ds) == 0 {
			return 0, 0
		}
		p := func(q float64) time.Duration {
			idx := int(float64(len(ds))*q+0.999999) - 1
			if idx < 0 {
				idx = 0
			}
			if idx >= len(ds) {
				idx = len(ds) - 1
			}
			return ds[idx]
		}
		return p(0.5), p(0.95)
	}
	ci50, ci95 := stat("checkin")
	cl50, cl95 := stat("claim")
	line := fmt.Sprintf("AGENT_SCALE agents=%d workers=%d enroll_ms=%d checkin_p50=%sms checkin_p95=%sms claim_p50=%sms claim_p95=%sms",
		n, workers, enrollDur.Milliseconds(), percentileMs(ci50), percentileMs(ci95), percentileMs(cl50), percentileMs(cl95))
	fmt.Fprintln(t.Output(), line)
	appendLoadReport(line)
}
