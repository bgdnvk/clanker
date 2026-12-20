package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// The read model is a durable, rebuildable projection of the immutable report
// history. Report writes mark their host pending atomically; reads project any
// pending hosts before querying so a failed or interrupted projection is
// visible and repaired instead of silently returning zero findings.
const readModelVersion = "1"

type readModelStatus struct {
	Ready      bool   `json:"ready"`
	Version    string `json:"version"`
	Pending    int    `json:"pending"`
	Generation int64  `json:"generation"`
	LastError  string `json:"last_error,omitempty"`
}

func (s *Server) readModelMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.store.DB().QueryRowContext(ctx, `SELECT v FROM read_model_meta WHERE k = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Server) setReadModelMeta(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO read_model_meta(k, v) VALUES (?,?)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v`, key, value)
	return err
}

func (s *Server) bumpReadModelGeneration(ctx context.Context, tx *sql.Tx) error {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT v FROM read_model_meta WHERE k = 'generation'`).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var n int64
	if raw != "" {
		_, _ = fmt.Sscan(raw, &n)
	}
	n++
	return s.setReadModelMeta(ctx, tx, "generation", fmt.Sprintf("%d", n))
}

// initializeReadModel prepares schema version metadata, enqueues every host
// that is missing a projection or whose latest run is newer, and removes
// projections for hosts that no longer have stored runs.
func (s *Server) initializeReadModel(ctx context.Context) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var version string
	err = tx.QueryRowContext(ctx, `SELECT v FROM read_model_meta WHERE k = 'version'`).Scan(&version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if version != readModelVersion {
		// A projection-schema bump invalidates every materialized row. The raw
		// runs are the source of truth; rebuild from them.
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_finding_rows`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_hosts`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_findings`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_pending`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO read_model_pending(host, marked_at, reason)
			SELECT DISTINCT host, ?, 'read model schema initialisation' FROM runs`, now); err != nil {
			return err
		}
		if err := s.setReadModelMeta(ctx, tx, "version", readModelVersion); err != nil {
			return err
		}
	}

	// Pick up runs written by older code or direct SQL, and hosts whose
	// projection is missing/stale relative to the newest stored run.
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO read_model_pending(host, marked_at, reason)
		SELECT r.host, ?, 'missing or stale projection'
		FROM (SELECT host, MAX(finished_at) AS latest FROM runs GROUP BY host) r
		LEFT JOIN read_model_hosts h ON h.host = r.host
		WHERE h.host IS NULL OR h.finished_at < r.latest`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_finding_rows WHERE finding_id IN (
		SELECT id FROM read_model_findings WHERE host NOT IN (SELECT DISTINCT host FROM runs))`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_hosts WHERE host NOT IN (SELECT DISTINCT host FROM runs)`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_findings WHERE host NOT IN (SELECT DISTINCT host FROM runs)`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.ensureReadModel(ctx)
}

// ensureReadModel repairs any pending projections and keeps the analyst
// overlay in sync with the improvement store. It is called before every read
// that depends on the projection.
func (s *Server) ensureReadModel(ctx context.Context) error {
	s.readModelMu.Lock()
	defer s.readModelMu.Unlock()
	if err := s.syncAnalystOverlay(ctx); err != nil {
		return fmt.Errorf("sync read model analyst overlay: %w", err)
	}
	return s.projectPendingHosts(ctx)
}

func (s *Server) projectPendingHosts(ctx context.Context) error {
	rows, err := s.store.DB().QueryContext(ctx, `SELECT host FROM read_model_pending ORDER BY marked_at, host`)
	if err != nil {
		return err
	}
	var hosts []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, h)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	const batchSize = 100
	var firstErr error
	for start := 0; start < len(hosts); start += batchSize {
		end := start + batchSize
		if end > len(hosts) {
			end = len(hosts)
		}
		type projectionWork struct {
			host   string
			proj   *hostProjection
			exists bool
		}
		works := make([]projectionWork, 0, end-start)
		for _, host := range hosts[start:end] {
			if err := ctx.Err(); err != nil {
				return err
			}
			proj, exists, err := s.computeHostProjection(ctx, host)
			if err != nil {
				_, _ = s.store.DB().ExecContext(ctx, `UPDATE read_model_pending
					SET attempts = attempts + 1, last_error = ?, marked_at = ? WHERE host = ?`,
					err.Error(), time.Now().UTC().Format(time.RFC3339), host)
				s.log.Warn("read model projection failed", "host", host, "err", err)
				if firstErr == nil {
					firstErr = fmt.Errorf("read model projection pending for %s: %w", host, err)
				}
				continue
			}
			works = append(works, projectionWork{host: host, proj: proj, exists: exists})
		}
		if len(works) == 0 {
			continue
		}
		tx, err := s.store.DB().BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		writeErr := error(nil)
		for _, w := range works {
			if err := s.writeProjectionTx(ctx, tx, w.host, w.proj, w.exists); err != nil {
				writeErr = err
				break
			}
		}
		if writeErr == nil {
			writeErr = s.bumpReadModelGeneration(ctx, tx)
		}
		if writeErr != nil {
			_ = tx.Rollback()
			for _, w := range works {
				_, _ = s.store.DB().ExecContext(ctx, `UPDATE read_model_pending
					SET attempts = attempts + 1, last_error = ?, marked_at = ? WHERE host = ?`,
					writeErr.Error(), time.Now().UTC().Format(time.RFC3339), w.host)
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("read model projection pending: %w", writeErr)
			}
			continue
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit read model projection: %w", err)
		}
	}
	return firstErr
}

// hostProjection is the per-host derived output computed from stored runs.
type hostProjection struct {
	host     *hostView
	findings []vulnRow
}

// hostAggregate is the projection's per-host summary used for fast facets,
// asset lists and overview metrics without scanning all findings rows.
type hostAggregate struct {
	findingCount, sevCritical, sevHigh, sevMedium, sevLow, sevUnknown                     int
	effConfirmed, effValidated, effProbable, effPotential, effNeeds, effNotAffected       int
	catOS, catApplication, catService, kevCount, fixAvailable                             int
	assetFindings, assetActionable, assetCritical, assetHigh, assetKEV                    int
	ovTotal, ovActionable, ovNeeds, ovCritical, ovHigh, ovMedium, ovLow, ovUnknown, ovKEV int
	ovAppFindings, ovAppActionable, ovAppKEV, ovOSFindings, ovOSActionable                int
	appDiscovered, appEvaluated, appUnmapped, appWithFindings, appNVDMissing, hasApps     int
}

func aggregateProjection(hv *hostView, findings []vulnRow) hostAggregate {
	var a hostAggregate
	appProducts := map[string]bool{}
	for _, row := range findings {
		a.findingCount++
		switch row.Severity {
		case "critical":
			a.sevCritical++
		case "high":
			a.sevHigh++
		case "medium":
			a.sevMedium++
		case "low":
			a.sevLow++
		case "unknown":
			a.sevUnknown++
		}
		switch row.Affected {
		case string(model.ApplicabilityConfirmed):
			a.effConfirmed++
		case string(model.ApplicabilityValidated):
			a.effValidated++
		case string(model.ApplicabilityProbable):
			a.effProbable++
		case string(model.ApplicabilityPotential):
			a.effPotential++
		case string(model.ApplicabilityNeedsInvestigation):
			a.effNeeds++
		case string(model.ApplicabilityNotAffected):
			a.effNotAffected++
		}
		category := findingCategory(row)
		switch category {
		case "os":
			a.catOS++
		case "application":
			a.catApplication++
		case "service":
			a.catService++
		}
		if row.KEV {
			a.kevCount++
		}
		if row.FixedVersion != "" {
			a.fixAvailable++
		}
		if row.Affected == string(model.ApplicabilityNotAffected) {
			continue
		}
		// Asset-list effective rule: everything except needs_investigation counts
		// as actionable.
		a.assetFindings++
		if row.Affected != string(model.ApplicabilityNeedsInvestigation) {
			a.assetActionable++
		}
		switch row.Severity {
		case "critical":
			a.assetCritical++
		case "high":
			a.assetHigh++
		}
		if row.KEV {
			a.assetKEV++
		}

		// Overview effective rule: confirmed/validated/probable are actionable.
		a.ovTotal++
		switch row.Severity {
		case "critical":
			a.ovCritical++
		case "high":
			a.ovHigh++
		case "medium":
			a.ovMedium++
		case "low":
			a.ovLow++
		case "unknown":
			a.ovUnknown++
		}
		switch row.Affected {
		case string(model.ApplicabilityConfirmed), string(model.ApplicabilityValidated), string(model.ApplicabilityProbable):
			a.ovActionable++
		case string(model.ApplicabilityNeedsInvestigation):
			a.ovNeeds++
		}
		if row.KEV {
			a.ovKEV++
		}
		if category == "application" {
			a.ovAppFindings++
			if row.Affected != string(model.ApplicabilityNeedsInvestigation) {
				a.ovAppActionable++
			}
			if row.KEV {
				a.ovAppKEV++
			}
			appProducts[row.Product] = true
		} else {
			a.ovOSFindings++
			if row.Affected != string(model.ApplicabilityNeedsInvestigation) {
				a.ovOSActionable++
			}
		}
	}
	a.appWithFindings = len(appProducts)
	if apps := hv.Coverage.Apps; apps != nil {
		a.hasApps = 1
		a.appDiscovered = apps.Discovered
		a.appEvaluated = apps.Evaluated
		a.appUnmapped = len(apps.Unrecognized)
		if apps.IntelFreshness == "never synchronized" {
			a.appNVDMissing = 1
		}
	}
	return a
}

func jsonList(v any, empty string) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return empty
	}
	return string(b)
}

// computeHostProjection derives one host's projection from its report
// history without writing. Reads happen outside the batch write transaction
// because the SQLite connection is single-connection.
func (s *Server) computeHostProjection(ctx context.Context, host string) (*hostProjection, bool, error) {
	runs, err := s.store.AllHostRuns(ctx, host)
	if err != nil {
		return nil, false, err
	}
	if len(runs) == 0 {
		return nil, false, nil
	}
	proj, err := s.buildHostProjection(ctx, host, runs)
	if err != nil {
		return nil, false, err
	}
	return proj, true, nil
}

var readModelHostCols = []string{
	"host", "report_id", "started_at", "finished_at", "tool_version", "mode",
	"os", "os_version", "arch", "is_container", "package_count", "complete_state",
	"summary_json", "packages_json", "updated_at",
	"finding_count", "severity_critical", "severity_high", "severity_medium", "severity_low", "severity_unknown",
	"eff_confirmed", "eff_validated", "eff_probable", "eff_potential", "eff_needs", "eff_not_affected",
	"cat_os", "cat_application", "cat_service", "kev_count", "fix_available",
	"asset_findings", "asset_actionable", "asset_critical", "asset_high", "asset_kev",
	"ov_total", "ov_actionable", "ov_needs", "ov_critical", "ov_high", "ov_medium", "ov_low", "ov_unknown", "ov_kev",
	"ov_app_findings", "ov_app_actionable", "ov_app_kev", "ov_os_findings", "ov_os_actionable",
	"app_discovered", "app_evaluated", "app_unmapped", "app_with_findings", "app_nvd_missing", "has_apps",
	"limitations_json", "errors_json", "incomplete_json",
}

func (s *Server) writeProjectionTx(ctx context.Context, tx *sql.Tx, host string, proj *hostProjection, exists bool) error {
	if !exists {
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_finding_rows WHERE finding_id IN (SELECT id FROM read_model_findings WHERE host = ?)`, host); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_hosts WHERE host = ?`, host); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_findings WHERE host = ?`, host); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM read_model_pending WHERE host = ?`, host)
		return err
	}
	summary := *proj.host
	summary.Findings = nil
	summary.Packages = nil
	summary.Feeds = nil
	summaryJSON, err := json.Marshal(&summary)
	if err != nil {
		return fmt.Errorf("encode host summary: %w", err)
	}
	packagesJSON, err := json.Marshal(proj.host.Packages)
	if err != nil {
		return fmt.Errorf("encode host packages: %w", err)
	}
	completeState := -1
	if proj.host.Complete != nil {
		if *proj.host.Complete {
			completeState = 1
		} else {
			completeState = 0
		}
	}
	agg := aggregateProjection(proj.host, proj.findings)
	updated := time.Now().UTC().Format(time.RFC3339)
	vals := []any{
		proj.host.Host, proj.host.ReportID, proj.host.StartedAt.UTC().Format(time.RFC3339),
		proj.host.FinishedAt.UTC().Format(time.RFC3339), proj.host.ToolVersion, proj.host.Mode,
		proj.host.Asset.OS, proj.host.Asset.OSVersion, proj.host.Asset.Arch,
		boolInt(proj.host.Asset.IsContainer), len(proj.host.Packages), completeState,
		string(summaryJSON), string(packagesJSON), updated,
		agg.findingCount, agg.sevCritical, agg.sevHigh, agg.sevMedium, agg.sevLow, agg.sevUnknown,
		agg.effConfirmed, agg.effValidated, agg.effProbable, agg.effPotential, agg.effNeeds, agg.effNotAffected,
		agg.catOS, agg.catApplication, agg.catService, agg.kevCount, agg.fixAvailable,
		agg.assetFindings, agg.assetActionable, agg.assetCritical, agg.assetHigh, agg.assetKEV,
		agg.ovTotal, agg.ovActionable, agg.ovNeeds, agg.ovCritical, agg.ovHigh, agg.ovMedium, agg.ovLow, agg.ovUnknown, agg.ovKEV,
		agg.ovAppFindings, agg.ovAppActionable, agg.ovAppKEV, agg.ovOSFindings, agg.ovOSActionable,
		agg.appDiscovered, agg.appEvaluated, agg.appUnmapped, agg.appWithFindings, agg.appNVDMissing, agg.hasApps,
		jsonList(proj.host.Coverage.Limitations, "[]"), jsonList(proj.host.Errors, "[]"), jsonList(proj.host.IncompleteReasons, "[]"),
	}
	if len(readModelHostCols) != len(vals) {
		return fmt.Errorf("read model host column/value mismatch: %d vs %d", len(readModelHostCols), len(vals))
	}
	ph := make([]string, len(readModelHostCols))
	for i := range ph {
		ph[i] = "?"
	}
	updates := make([]string, 0, len(readModelHostCols)-1)
	for _, c := range readModelHostCols[1:] {
		updates = append(updates, c+"=excluded."+c)
	}
	// #nosec G202 -- column names come from the fixed readModelHostCols slice; every value is bound as a parameter.
	if _, err := tx.ExecContext(ctx, `INSERT INTO read_model_hosts (`+strings.Join(readModelHostCols, ",")+`) VALUES (`+strings.Join(ph, ",")+`)
		ON CONFLICT(host) DO UPDATE SET `+strings.Join(updates, ","), vals...); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_finding_rows WHERE finding_id IN (SELECT id FROM read_model_findings WHERE host = ?)`, host); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_findings WHERE host = ?`, host); err != nil {
		return err
	}
	insertFinding, err := tx.PrepareContext(ctx, `INSERT INTO read_model_findings
		(id, host, report_id, fingerprint, cve, asset, product, installed_version, ecosystem,
		 severity, affected, effective, category, kev, fixed_version, source, advisory_id,
		 risk_score, epss_score, first_seen, last_seen, unverified, position, search_text)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer insertFinding.Close()
	insertRow, err := tx.PrepareContext(ctx, `INSERT INTO read_model_finding_rows (finding_id, row_json) VALUES (?,?)`)
	if err != nil {
		return err
	}
	defer insertRow.Close()
	for i := range proj.findings {
		row := &proj.findings[i]
		rowJSON, err := json.Marshal(row)
		if err != nil {
			return fmt.Errorf("encode finding %s: %w", row.ID, err)
		}
		epss := -1.0
		if row.EPSS != nil {
			epss = *row.EPSS
		}
		if _, err := insertFinding.ExecContext(ctx,
			row.ID, host, row.ReportID, row.Fingerprint, row.CVE, row.Asset, row.Product,
			row.InstalledVersion, row.Ecosystem, row.Severity, row.Affected, row.Affected,
			findingCategory(*row), boolInt(row.KEV), row.FixedVersion, row.Source, row.AdvisoryID,
			row.RiskScore, epss, row.FirstSeen, row.LastSeen, boolInt(row.Unverified), i,
			findingSearchText(*row)); err != nil {
			return fmt.Errorf("insert projected finding %s: %w", row.ID, err)
		}
		if _, err := insertRow.ExecContext(ctx, row.ID, string(rowJSON)); err != nil {
			return fmt.Errorf("insert projected finding row %s: %w", row.ID, err)
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM read_model_pending WHERE host = ?`, host)
	return err
}

// buildHostProjection reproduces the historical dataset semantics for a
// single host: the newest assessment is authoritative, and earlier incomplete
// assessments contribute only positive evidence not covered by a complete run.
func (s *Server) buildHostProjection(ctx context.Context, host string, runs []intel.RunSummary) (*hostProjection, error) {
	newest := runs[0]
	priorIDs := []string{}
	firstSeen := map[string]time.Time{}
	covered := false
	for i := range runs {
		run := runs[i]
		newestRun := i == 0
		needed := false
		for _, fp := range run.FindingIDs {
			_, exists := firstSeen[fp]
			if !exists && !covered {
				needed = true
			}
			if exists || !covered {
				firstSeen[fp] = run.FinishedAt
			}
		}
		if !newestRun && needed {
			priorIDs = append(priorIDs, run.ID)
		}
		if !run.Incomplete {
			covered = true
		}
	}

	rep, err := s.readDatasetReport(ctx, newest.ID)
	if err != nil {
		return nil, err
	}
	hv := &hostView{
		Complete: newest.Complete, IncompleteReasons: newest.IncompleteReasons,
		EvidenceCompleteness: rep.Metadata.EvidenceCompleteness,
		Host:                 rep.Metadata.Host,
		ReportID:             rep.ReportID,
		StartedAt:            rep.Metadata.StartedAt,
		Offline:              rep.Metadata.Offline,
		ToolVersion:          rep.Metadata.ToolVersion,
		Mode:                 rep.Metadata.Mode,
		Policy:               policyView{FailOn: rep.Metadata.Policy.FailOnSeverity, FailOnKEV: rep.Metadata.Policy.FailOnKEV},
		Errors:               rep.Metadata.Errors,
		Asset: assetInfo{
			Hostname: rep.Inventory.Asset.Hostname, OS: rep.Inventory.Asset.OS,
			OSVersion: rep.Inventory.Asset.OSVersion, OSCodename: rep.Inventory.Asset.OSCodename,
			Kernel: rep.Inventory.Asset.Kernel, Arch: rep.Inventory.Asset.Arch,
			DistroID: rep.Inventory.Asset.DistroID, IsContainer: rep.Inventory.Asset.IsContainer,
		},
		Coverage: coverageView{
			PackagesInspected: rep.Metadata.Coverage.PackagesInspected,
			PackagesMatched:   rep.Metadata.Coverage.PackagesMatched,
			AdvisoriesChecked: rep.Metadata.Coverage.AdvisoriesChecked,
			Sources:           rep.Metadata.Coverage.Sources,
			NotCovered:        rep.Metadata.Coverage.NotCovered,
			Limitations:       rep.Metadata.Coverage.Limitations,
			Notes:             rep.Metadata.Coverage.Notes,
			Apps:              rep.Metadata.Coverage.Apps,
		},
	}
	declared := model.ScanMetadata{
		Complete:             rep.Metadata.Complete,
		IncompleteReasons:    rep.Metadata.IncompleteReasons,
		Errors:               rep.Metadata.Errors,
		EvidenceCompleteness: rep.Metadata.EvidenceCompleteness,
	}
	if rep.Metadata.Complete == nil || !*rep.Metadata.Complete || len(rep.Metadata.Errors) > 0 || len(rep.Metadata.IncompleteReasons) > 0 || !declared.AllScopesComplete() {
		hv.Complete = rep.Metadata.Complete
		if len(rep.Metadata.Errors) > 0 || len(rep.Metadata.IncompleteReasons) > 0 || !declared.AllScopesComplete() {
			v := false
			hv.Complete = &v
		}
	}
	if len(hv.IncompleteReasons) == 0 {
		hv.IncompleteReasons = rep.Metadata.IncompleteReasons
		if len(hv.IncompleteReasons) == 0 {
			for _, scope := range model.OrderedScopes() {
				if rec, ok := rep.Metadata.EvidenceCompleteness[string(scope)]; ok && !rec.Complete {
					hv.IncompleteReasons = append(hv.IncompleteReasons, rec.Reasons...)
				}
			}
		}
	}
	if hv.ReportID == "" {
		hv.ReportID = newest.ID
	}
	if hv.Host == "" {
		hv.Host = newest.Host
		hv.Asset.Hostname = newest.Host
	}
	if rep.Metadata.FinishedAt != nil {
		hv.FinishedAt = *rep.Metadata.FinishedAt
	} else {
		hv.FinishedAt = newest.FinishedAt
	}
	hv.Packages = append(hv.Packages, rep.Inventory.Packages...)
	for _, sk := range rep.Metadata.SkippedChecks {
		hv.Skipped = append(hv.Skipped, skippedRow{Check: sk.Check, Reason: sk.Reason})
	}
	findings := []vulnRow{}
	seen := map[string]bool{}
	addFindings := func(doc reportDoc, previous bool) {
		suppressed, reasons := suppressDistroPythonDuplicates(doc)
		if !previous {
			hv.Suppressed = append(hv.Suppressed, reasons...)
		}
		for _, f := range doc.Findings {
			if suppressed[f.FindingID] {
				continue
			}
			row := toVulnRow(hv.Host, doc.ReportID, doc.Metadata.Mode, f)
			if seen[row.ID] {
				continue
			}
			if previous {
				if row.Affected == string(model.ApplicabilityNotAffected) {
					continue
				}
				row.Unverified = true
				row.Validation = "unverified"
				row.Affected = string(model.ApplicabilityNeedsInvestigation)
			}
			if fs := firstSeen[row.Fingerprint]; !fs.IsZero() {
				row.FirstSeen = fs.UTC().Format(time.RFC3339)
			}
			seen[row.ID] = true
			findings = append(findings, row)
		}
	}
	addFindings(rep, false)
	for _, id := range priorIDs {
		old, err := s.readDatasetReport(ctx, id)
		if err != nil {
			return nil, err
		}
		addFindings(old, true)
	}
	hv.Findings = findings
	return &hostProjection{host: hv, findings: findings}, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func findingSearchText(v vulnRow) string {
	fields := []string{v.CVE, v.Product, v.Asset, v.InstalledVersion, v.Ecosystem, v.AdvisoryID}
	fields = append(fields, v.Aliases...)
	return strings.ToLower(strings.Join(fields, "\x1f"))
}

// loadDatasetFromReadModel loads the compact materialized projection instead of
// parsing every raw report JSON. It preserves the existing dataset view shape
// for handlers that still operate on a full snapshot.
func (s *Server) loadDatasetFromReadModel(ctx context.Context) (*dataset, error) {
	if err := s.ensureReadModel(ctx); err != nil {
		return nil, err
	}
	ds := &dataset{Hosts: map[string]*hostView{}, ByID: map[string]*vulnRow{}}
	feeds, _ := s.feedRows(ctx)
	hostRows, err := s.store.DB().QueryContext(ctx, `SELECT summary_json, packages_json FROM read_model_hosts ORDER BY host`)
	if err != nil {
		return nil, err
	}
	for hostRows.Next() {
		var summaryJSON, packagesJSON string
		if err := hostRows.Scan(&summaryJSON, &packagesJSON); err != nil {
			hostRows.Close()
			return nil, err
		}
		var hv hostView
		if err := json.Unmarshal([]byte(summaryJSON), &hv); err != nil {
			hostRows.Close()
			return nil, fmt.Errorf("decode projected host: %w", err)
		}
		if err := json.Unmarshal([]byte(packagesJSON), &hv.Packages); err != nil {
			hostRows.Close()
			return nil, fmt.Errorf("decode projected packages: %w", err)
		}
		hv.Findings = []vulnRow{}
		hv.Feeds = feeds
		ds.Hosts[hv.Host] = &hv
	}
	if err := hostRows.Close(); err != nil {
		return nil, err
	}
	if err := hostRows.Err(); err != nil {
		return nil, err
	}

	findingRows, err := s.store.DB().QueryContext(ctx, `SELECT f.host, r.row_json FROM read_model_findings f
		JOIN read_model_finding_rows r ON r.finding_id = f.id ORDER BY f.host, f.position, f.id`)
	if err != nil {
		return nil, err
	}
	defer findingRows.Close()
	for findingRows.Next() {
		var host, rowJSON string
		if err := findingRows.Scan(&host, &rowJSON); err != nil {
			return nil, err
		}
		var row vulnRow
		if err := json.Unmarshal([]byte(rowJSON), &row); err != nil {
			return nil, fmt.Errorf("decode projected finding: %w", err)
		}
		hv := ds.Hosts[host]
		if hv == nil {
			return nil, fmt.Errorf("read model finding references missing host %q", host)
		}
		hv.Findings = append(hv.Findings, row)
		rv := row
		ds.Vulns = append(ds.Vulns, rv)
		ds.ByID[row.ID] = &rv
	}
	if err := findingRows.Err(); err != nil {
		return nil, err
	}
	if err := findingRows.Close(); err != nil {
		return nil, err
	}

	runs, err := s.store.ListRuns(ctx, 200)
	if err != nil {
		return nil, err
	}
	ds.Runs = runs
	if s.improve != nil {
		if states, err := s.improve.States(ctx); err == nil && len(states) > 0 {
			ds.applyAnalystStates(states)
		}
	}
	return ds, nil
}

// syncAnalystOverlay keeps the SQL overlay table aligned with the improvement
// engine so SQL filters/facets see analyst-verified applicability.
func (s *Server) syncAnalystOverlay(ctx context.Context) error {
	if s.improve == nil {
		return nil
	}
	states, err := s.improve.States(ctx)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(states))
	entries := make([]string, 0, len(states))
	for id, st := range states {
		keys = append(keys, id)
		entries = append(entries, id+"\x00"+st.Applicability)
	}
	sort.Strings(keys)
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\x01")))
	hash := hex.EncodeToString(sum[:])
	current, err := s.readModelMeta(ctx, "analyst_overlay_hash")
	if err != nil {
		return err
	}
	if current == hash {
		return nil
	}
	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM read_model_analyst`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO read_model_analyst(finding_id, applicability) VALUES (?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, id := range keys {
		if _, err := stmt.ExecContext(ctx, id, states[id].Applicability); err != nil {
			return err
		}
	}
	if err := s.setReadModelMeta(ctx, tx, "analyst_overlay_hash", hash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) readModelStatusNow(ctx context.Context) readModelStatus {
	st := readModelStatus{Version: readModelVersion, Ready: true}
	if v, err := s.readModelMeta(ctx, "version"); err == nil {
		st.Version = v
	}
	var pending int
	var lastErr string
	if err := s.store.DB().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(last_error), '') FROM read_model_pending`).Scan(&pending, &lastErr); err == nil {
		st.Pending = pending
		st.LastError = lastErr
	}
	if raw, err := s.readModelMeta(ctx, "generation"); err == nil && raw != "" {
		_, _ = fmt.Sscan(raw, &st.Generation)
	}
	st.Ready = st.Pending == 0 && st.Version == readModelVersion
	return st
}

func (s *Server) writeDatasetError(w http.ResponseWriter, err error) {
	if strings.Contains(err.Error(), "read model projection pending") {
		writeError(w, http.StatusServiceUnavailable, "read_model_lag", err.Error())
		return
	}
	writeError(w, http.StatusInternalServerError, "dataset_error", err.Error())
}
