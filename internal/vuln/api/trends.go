package api

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
)

// Asset vulnerability trends are projected from immutable post-scan snapshots.
// The endpoint reads one indexed query; it never scans or recomputes historical
// reports per request.

type trendPoint struct {
	ScanID      string    `json:"scan_id"`
	ReportID    string    `json:"report_id"`
	CompletedAt time.Time `json:"completed_at"`

	Total         int `json:"total"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	Informational int `json:"informational"`
	Unknown       int `json:"unknown"`
	KEVCount      int `json:"kev_count"`

	NewlyDetected *int `json:"newly_detected"`
	Remediated    *int `json:"remediated"`
	Reopened      *int `json:"reopened"`
	NetChange     *int `json:"net_change"`

	ScanStatus         string   `json:"scan_status"`
	AssessmentComplete bool     `json:"assessment_complete"`
	ToolVersion        string   `json:"tool_version,omitempty"`
	AdvisoryVersion    string   `json:"advisory_version,omitempty"`
	AdvisoryChanged    bool     `json:"advisory_changed"`
	DetectionChanged   bool     `json:"detection_changed"`
	Source             string   `json:"source"`
	IncompleteReasons  []string `json:"incomplete_reasons,omitempty"`
}

type trendSummary struct {
	CurrentTotal     int      `json:"current_total"`
	PeriodStartTotal int      `json:"period_start_total"`
	NetChange        int      `json:"net_change"`
	PercentChange    *float64 `json:"percent_change"`
	NewlyDetected    *int     `json:"newly_detected"`
	Remediated       *int     `json:"remediated"`
	Reopened         *int     `json:"reopened"`
	Trend            string   `json:"trend"`
	AdvisoryChanged  bool     `json:"advisory_changed"`
	DetectionChanged bool     `json:"detection_changed"`
	StartScanID      string   `json:"start_scan_id,omitempty"`
	CurrentScanID    string   `json:"current_scan_id,omitempty"`
}

type trendResponse struct {
	Asset     string           `json:"asset"`
	Range     string           `json:"range"`
	From      *time.Time       `json:"from,omitempty"`
	To        *time.Time       `json:"to,omitempty"`
	Points    []trendPoint     `json:"points"`
	Summary   *trendSummary    `json:"summary"`
	Available trends.Available `json:"available"`
}

var trendRanges = map[string]time.Duration{
	"7d":   7 * 24 * time.Hour,
	"30d":  30 * 24 * time.Hour,
	"90d":  90 * 24 * time.Hour,
	"180d": 180 * 24 * time.Hour,
	"1y":   365 * 24 * time.Hour,
	"365d": 365 * 24 * time.Hour,
	"all":  0,
}

func (s *Server) handleAssetVulnerabilityTrends(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.PathValue("host"))
	if host == "" {
		writeError(w, http.StatusBadRequest, "invalid_asset", "asset is required")
		return
	}
	rangeName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
	if rangeName == "" {
		rangeName = "30d"
	}
	if rangeName == "year" {
		rangeName = "1y"
	}
	dur, ok := trendRanges[rangeName]
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_range",
			"range must be one of 7d, 30d, 90d, 180d, 1y, all")
		return
	}
	now := s.opts.Now().UTC()
	var from, to *time.Time
	if rangeName != "all" {
		f := now.Add(-dur)
		from = &f
		u := now
		to = &u
	}

	available, err := s.trends.Available(r.Context(), host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "trend_error", err.Error())
		return
	}
	snaps, err := s.trends.List(r.Context(), host, from, to)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "trend_error", err.Error())
		return
	}
	if available.TotalSnapshots == 0 && len(snaps) == 0 {
		known, err := s.trends.HasAsset(r.Context(), host)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "trend_error", err.Error())
			return
		}
		if !known {
			writeError(w, http.StatusNotFound, "asset_not_found", "no assessment recorded for this asset")
			return
		}
	}

	resp := trendResponse{Asset: host, Range: rangeName, From: from, To: to, Points: []trendPoint{}}
	if rangeName == "all" {
		if len(snaps) > 0 {
			if first, ok := parseTrendTime(snaps[0].CompletedAt); ok {
				resp.From = &first
			}
			if last, ok := parseTrendTime(snaps[len(snaps)-1].CompletedAt); ok {
				resp.To = &last
			}
		}
	}
	for _, snap := range snaps {
		t, _ := parseTrendTime(snap.CompletedAt)
		resp.Points = append(resp.Points, trendPoint{
			ScanID: snap.ScanID, ReportID: snap.ScanID, CompletedAt: t,
			Total: snap.Total, Critical: snap.Critical, High: snap.High,
			Medium: snap.Medium, Low: snap.Low, Informational: snap.Informational,
			Unknown: snap.Unknown, KEVCount: snap.KEVCount,
			NewlyDetected: snap.NewlyDetected, Remediated: snap.Remediated,
			Reopened: snap.Reopened, NetChange: snap.NetChange,
			ScanStatus: snap.ScanStatus, AssessmentComplete: snap.AssessmentComplete,
			ToolVersion: snap.ToolVersion, AdvisoryVersion: snap.AdvisoryVersion,
			AdvisoryChanged: snap.AdvisoryChanged, DetectionChanged: snap.DetectionChanged,
			Source: snap.Source, IncompleteReasons: snap.IncompleteReasons,
		})
	}
	resp.Available = available
	resp.Summary = summarizeTrend(resp.Points)
	writeJSON(w, http.StatusOK, resp)
}

func parseTrendTime(raw string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func summarizeTrend(points []trendPoint) *trendSummary {
	if len(points) == 0 {
		return nil
	}
	start, current := points[0], points[len(points)-1]
	net := current.Total - start.Total
	var pct *float64
	if start.Total != 0 {
		v := math.Round((float64(net)/float64(start.Total))*1000) / 10
		pct = &v
	}
	trend := "unchanged"
	if net < 0 {
		trend = "improving"
	} else if net > 0 {
		trend = "worsening"
	}
	s := &trendSummary{
		CurrentTotal: current.Total, PeriodStartTotal: start.Total,
		NetChange: net, PercentChange: pct, Trend: trend,
		StartScanID: start.ScanID, CurrentScanID: current.ScanID,
	}
	// Lifecycle sums are returned only when at least one snapshot in the range
	// has reliable values; a missing metric is null rather than fabricated zero.
	var newSum, remSum, reopenSum int
	var hasNew, hasRem, hasReopen bool
	for _, p := range points {
		if p.NewlyDetected != nil {
			newSum += *p.NewlyDetected
			hasNew = true
		}
		if p.Remediated != nil {
			remSum += *p.Remediated
			hasRem = true
		}
		if p.Reopened != nil {
			reopenSum += *p.Reopened
			hasReopen = true
		}
		if p.AdvisoryChanged {
			s.AdvisoryChanged = true
		}
		if p.DetectionChanged {
			s.DetectionChanged = true
		}
	}
	if hasNew {
		s.NewlyDetected = &newSum
	}
	if hasRem {
		s.Remediated = &remSum
	}
	if hasReopen {
		s.Reopened = &reopenSum
	}
	return s
}

// recordVulnerabilitySnapshot stores a trend point after a complete report has
// been reconciled into remediation state. Errors are logged, never allowed to
// fail the assessment that already succeeded.
func (s *Server) recordVulnerabilitySnapshot(rep model.Report, reopened int) {
	if s.trends == nil {
		return
	}
	in, ok := trends.FromReport(rep, trends.BuildOptions{
		CompletedAt: s.opts.Now(), Reopened: &reopened, Source: trends.SourceScan,
	})
	if !ok {
		return
	}
	created, err := s.trends.Record(context.Background(), in)
	if err != nil {
		s.log.Warn("record vulnerability trend snapshot", "report", rep.ReportID, "host", rep.Metadata.Host, "err", err)
		return
	}
	if created {
		s.log.Debug("vulnerability trend snapshot recorded", "report", rep.ReportID, "host", rep.Metadata.Host,
			"total", in.Total)
	}
}

// backfillVulnerabilityTrends builds snapshots from complete historical reports
// that predate the snapshot table. Existing snapshots are left untouched.
func (s *Server) backfillVulnerabilityTrends() {
	if s.trends == nil {
		return
	}
	created, err := s.trends.BackfillFromRuns(context.Background())
	if err != nil {
		s.log.Warn("backfill vulnerability trend snapshots", "err", err)
		return
	}
	if created > 0 {
		s.log.Info("vulnerability trend snapshots backfilled", "created", created)
	}
}
