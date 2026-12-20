// Package remediate turns findings into owned remediation work.
//
// A finding says "this host has this problem". A remediation item says who is
// responsible, when it is due, and where it is in its lifecycle — the part an
// organisation actually manages. Findings stay immutable evidence: an item can only
// reach "resolved" through verification, never by someone marking it done.
package remediate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// State is the lifecycle of a remediation item.
type State string

// The lifecycle, in the order it normally moves. "Awaiting ownership" and the three
// terminal states are deliberately reachable from anywhere that still has work to do.
const (
	StateDetected            State = "detected"
	StateValidated           State = "validated"
	StateAwaitingOwnership   State = "awaiting_ownership"
	StateAssigned            State = "assigned"
	StateAwaitingApproval    State = "awaiting_approval"
	StateScheduled           State = "scheduled"
	StateInProgress          State = "in_progress"
	StateApplied             State = "remediation_applied"
	StatePendingVerification State = "pending_verification"
	StateResolved            State = "resolved"
	StateFailed              State = "failed"
	StateRiskAccepted        State = "risk_accepted"
	StateFalsePositive       State = "false_positive"
)

// AllStates is the closed set used for validation.
var AllStates = []State{
	StateDetected, StateValidated, StateAwaitingOwnership, StateAssigned,
	StateAwaitingApproval, StateScheduled, StateInProgress, StateApplied,
	StatePendingVerification, StateResolved, StateFailed, StateRiskAccepted,
	StateFalsePositive,
}

// ValidState reports whether s is one of the defined states.
func ValidState(s State) bool {
	for _, candidate := range AllStates {
		if candidate == s {
			return true
		}
	}
	return false
}

// terminal states need no further work.
func terminal(s State) bool {
	return s == StateResolved || s == StateRiskAccepted || s == StateFalsePositive
}

// allowedTransitions encodes the workflow. It is deliberately explicit: a closed set
// is the only thing that stops "someone set the field" from becoming "work is done".
var allowedTransitions = map[State][]State{
	StateDetected:            {StateValidated, StateAwaitingOwnership, StateAssigned, StateRiskAccepted, StateFalsePositive},
	StateValidated:           {StateAwaitingOwnership, StateAssigned, StateRiskAccepted, StateFalsePositive},
	StateAwaitingOwnership:   {StateAssigned, StateValidated, StateRiskAccepted, StateFalsePositive},
	StateAssigned:            {StateAwaitingApproval, StateScheduled, StateInProgress, StateAwaitingOwnership, StateRiskAccepted, StateFalsePositive, StateDetected},
	StateAwaitingApproval:    {StateScheduled, StateInProgress, StateAssigned, StateRiskAccepted, StateFalsePositive},
	StateScheduled:           {StateInProgress, StateAwaitingApproval, StateAssigned, StateFailed},
	StateInProgress:          {StateApplied, StateFailed, StatePendingVerification},
	StateApplied:             {StatePendingVerification, StateFailed, StateInProgress},
	StatePendingVerification: {StateResolved, StateFailed, StateInProgress},
	StateFailed:              {StateAssigned, StateInProgress, StateScheduled, StateRiskAccepted},
	// A resolved or accepted item reopens as "detected" when a later assessment sees
	// the vulnerability again; a false positive stays closed.
	StateResolved:      {StateDetected},
	StateRiskAccepted:  {StateDetected},
	StateFalsePositive: {},
}

// CanTransition reports whether from → to is a legal move.
func CanTransition(from, to State) bool {
	if from == to {
		return true
	}
	for _, candidate := range allowedTransitions[from] {
		if candidate == to {
			return true
		}
	}
	return false
}

// Ownership is the responsibility recorded for one asset.
type Ownership struct {
	Asset             string `json:"asset"`
	Team              string `json:"team,omitempty"`
	Owner             string `json:"owner,omitempty"`
	Service           string `json:"service,omitempty"`
	Environment       string `json:"environment,omitempty"`
	Criticality       string `json:"criticality,omitempty"` // low|medium|high|critical
	Exposure          string `json:"exposure,omitempty"`    // internal|internet
	Contact           string `json:"contact,omitempty"`     // escalation path
	Mechanism         string `json:"mechanism,omitempty"`   // manual|agent
	MaintenanceWindow string `json:"maintenance_window,omitempty"`
	// Access describes how a person reaches the host, so a ticket can say it. These are
	// references, never credentials: a username, a jump host, a runbook URL. No keys, no
	// passwords, and nothing that would make this table a secret store.
	SSHUser    string    `json:"ssh_user,omitempty"`
	SSHPort    int       `json:"ssh_port,omitempty"`
	SSHHost    string    `json:"ssh_host,omitempty"` // empty means "the asset name"
	SSHJump    string    `json:"ssh_jump,omitempty"` // bastion host, if one is required
	RunbookURL string    `json:"runbook_url,omitempty"`
	Source     string    `json:"source,omitempty"` // manual|cmdb|cloud_tag|repo|triage
	Status     string    `json:"status"`           // owned|triage
	UpdatedAt  time.Time `json:"updated_at"`
}

// Item is one remediation work item.
type Item struct {
	ID               string `json:"id"`
	Asset            string `json:"asset"`
	FindingKey       string `json:"finding_key"`
	VulnerabilityID  string `json:"vulnerability_id"`
	Product          string `json:"product"`
	InstalledVersion string `json:"installed_version"`
	Ecosystem        string `json:"ecosystem"`
	Severity         string `json:"severity"`
	Category         string `json:"category"`
	// EvidenceScope names the evidence category (packages, applications,
	// windows_updates, network) that must be complete to verify this item.
	// Empty on items created before scoped completeness; derive from
	// Ecosystem and Category in that case.
	EvidenceScope string     `json:"evidence_scope,omitempty"`
	Team          string     `json:"team,omitempty"`
	Owner         string     `json:"owner,omitempty"`
	State         State      `json:"state"`
	Priority      string     `json:"priority"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	FixedVersion  string     `json:"fixed_version,omitempty"`
	Remediation   string     `json:"remediation,omitempty"`
	Evidence      string     `json:"evidence,omitempty"`
	ReportID      string     `json:"report_id,omitempty"`
	// VerifiedReport is the assessment whose absence of this finding resolved the item.
	// It is the receipt: without one, "resolved" is only an assertion.
	VerifiedReport string `json:"verified_report_id,omitempty"`
	// Acceptance is the exception register: an accepted risk always has who, why and
	// until when. An exception without an end date is just a forgotten finding.
	AcceptReason    string     `json:"accept_reason,omitempty"`
	AcceptedBy      string     `json:"accepted_by,omitempty"`
	AcceptExpiresAt *time.Time `json:"accept_expires_at,omitempty"`
	Notes           string     `json:"notes,omitempty"`
	FirstSeen       time.Time  `json:"first_seen"`
	LastSeen        time.Time  `json:"last_seen"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// Overdue reports whether the item is past due and still needs work.
func (i Item) Overdue(now time.Time) bool {
	return i.DueAt != nil && !terminal(i.State) && now.After(*i.DueAt)
}

// AcceptanceExpired reports whether an accepted risk has passed its review date.
func (i Item) AcceptanceExpired(now time.Time) bool {
	return i.State == StateRiskAccepted && i.AcceptExpiresAt != nil && now.After(*i.AcceptExpiresAt)
}

// AcceptanceEndsSoon reports an exception that needs review within the window.
func (i Item) AcceptanceEndsSoon(now time.Time, window time.Duration) bool {
	if i.State != StateRiskAccepted || i.AcceptExpiresAt == nil {
		return false
	}
	return !now.After(*i.AcceptExpiresAt) && i.AcceptExpiresAt.Before(now.Add(window))
}

// Policy configures deadlines and routing. Zero values fall back to the documented
// defaults so a fresh deployment behaves sensibly without any configuration.
type Policy struct {
	// Days is the remediation window per severity.
	Days map[string]int `json:"days"`
	// AccelerateKEV treats known-exploited findings as critical.
	AccelerateKEV bool `json:"accelerate_kev"`
	// AccelerateInternetExposure treats internet-facing assets as one severity higher.
	AccelerateInternetExposure bool `json:"accelerate_internet_exposure"`
	// Teams overrides the default responsibility mapping per category.
	Teams map[string]string `json:"teams"`
}

// DefaultPolicy is the illustrative default from the requirements: 7/30/60/90 days,
// KEV and internet exposure escalate. Every value is configurable.
func DefaultPolicy() Policy {
	return Policy{
		Days:                       map[string]int{"critical": 7, "high": 30, "medium": 60, "low": 90, "unknown": 90},
		AccelerateKEV:              true,
		AccelerateInternetExposure: true,
		Teams:                      nil,
	}
}

// DefaultTeams is the responsibility model from the requirements, used when the
// organisation has not overridden a category.
//
// Every key here must be producible by Category: a mapping no finding can ever reach is
// configuration that reads as if it were in force while doing nothing. Two keys from the
// original requirements were dropped for exactly that reason — "app_source" (source
// scanning is not part of this build) and "policy_exception" (an accepted risk is a
// state, not a classification). TestDefaultTeamsAreAllReachable enforces this.
var DefaultTeams = map[string]string{
	"os_package":          "Infrastructure",
	"app_dependency":      "Development",
	"desktop_application": "Workplace Technology",
	"container_image":     "Platform Engineering",
	"cloud_config":        "Cloud Engineering",
	"infrastructure":      "DevOps",
}

func (p Policy) teams() map[string]string {
	out := make(map[string]string, len(DefaultTeams))
	for k, v := range DefaultTeams {
		out[k] = v
	}
	for k, v := range p.Teams {
		if strings.TrimSpace(v) != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

func raise(sev string) string {
	switch strings.ToLower(sev) {
	case "low":
		return "medium"
	case "medium":
		return "high"
	case "high", "critical":
		return "critical"
	default:
		return "unknown"
	}
}

// EffectiveSeverity applies the escalation rules that change a deadline.
func (p Policy) EffectiveSeverity(f model.Finding, own Ownership) string {
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if sev == "" {
		sev = "unknown"
	}
	if p.AccelerateKEV && (f.CISAKEV || f.KEV != nil) {
		sev = "critical"
	}
	if p.AccelerateInternetExposure && strings.EqualFold(own.Exposure, "internet") {
		sev = raise(sev)
	}
	return sev
}

// DueAt computes the deadline for a finding on an owned asset. nil means the
// organisation has no window for that severity, so no deadline is invented.
func (p Policy) DueAt(now time.Time, f model.Finding, own Ownership) (*time.Time, string) {
	sev := p.EffectiveSeverity(f, own)
	days, ok := p.days()[sev]
	if !ok || days <= 0 {
		return nil, sev
	}
	due := now.AddDate(0, 0, days).UTC()
	return &due, sev
}

func (p Policy) days() map[string]int {
	if len(p.Days) == 0 {
		return DefaultPolicy().Days
	}
	return p.Days
}

// Priority maps severity, exploitation and what the asset is worth to an operational rank.
//
// Business criticality raises the rank but never the severity: a "high" finding on a
// payment host is still high, it is simply worked sooner. Conflating the two is how severity
// loses its meaning.
func (p Policy) Priority(f model.Finding, own Ownership) string {
	sev := p.EffectiveSeverity(f, own)
	// A business-critical or internet-facing asset is stepped up one rank, once.
	if sev != "critical" && (strings.EqualFold(own.Criticality, "critical") ||
		strings.EqualFold(own.Criticality, "high")) {
		sev = raise(sev)
	}
	switch sev {
	case "critical":
		return "P1"
	case "high":
		return "P2"
	case "medium":
		return "P3"
	default:
		return "P4"
	}
}

// Category classifies a finding so the responsibility mapping can answer it.
//
// The classification is deliberately conservative: container and application
// ecosystems are distinguished from OS packages because they route to different
// teams, and anything unknown is treated as an OS/infrastructure concern only when
// the ecosystem actually says so — otherwise it is returned as unclassified and the
// asset goes to triage rather than to an arbitrary team.
func Category(f model.Finding) string {
	eco := strings.ToLower(f.Ecosystem)
	switch {
	case strings.HasPrefix(eco, "container"), strings.Contains(eco, "image"):
		return "container_image"
	case strings.Contains(eco, "terraform"), strings.Contains(eco, "cloudformation"),
		strings.Contains(eco, "helm"), strings.Contains(eco, "kubernetes"), strings.Contains(eco, "k8s"),
		strings.Contains(eco, "ansible"), strings.Contains(eco, "pulumi"), strings.Contains(eco, "iac"),
		strings.Contains(eco, "aws"), strings.Contains(eco, "azure"), strings.Contains(eco, "gcp"),
		strings.Contains(eco, "cloud"):
		// Configuration of infrastructure-as-code platforms, where a fix is a plan and
		// an apply rather than a package upgrade in the owning team's release cycle.
		return "cloud_config"
	case strings.Contains(eco, "firmware"), strings.Contains(eco, "bios"), strings.Contains(eco, "uefi"),
		strings.Contains(eco, "kernel"), strings.Contains(eco, "hypervisor"), strings.Contains(eco, "esxi"),
		strings.Contains(eco, "hardware"):
		// Below the OS package layer: firmware and hypervisor patches need a maintenance
		// window and a restart, which is a different process from a package upgrade.
		return "infrastructure"
	case strings.Contains(eco, "npm"), strings.Contains(eco, "pypi"), strings.Contains(eco, "pip"),
		strings.Contains(eco, "rubygems"), strings.Contains(eco, "gem"), strings.Contains(eco, "maven"),
		strings.Contains(eco, "go"), strings.Contains(eco, "cargo"), strings.Contains(eco, "nuget"),
		strings.Contains(eco, "packagist"):
		return "app_dependency"
	case strings.Contains(eco, "ubuntu"), strings.Contains(eco, "debian"), strings.Contains(eco, "rhel"),
		strings.Contains(eco, "centos"), strings.Contains(eco, "fedora"), strings.Contains(eco, "alpine"),
		strings.Contains(eco, "suse"), strings.Contains(eco, "amazon"), strings.Contains(eco, "rocky"),
		strings.Contains(eco, "alma"):
		return "os_package"
	case strings.Contains(eco, "windows"):
		// Windows findings are either OS servicing (Microsoft's update
		// guidance) or installed desktop applications (NVD CPE
		// correlation). Applications are a different work stream: the fix
		// is a vendor upgrade, not a servicing operation.
		if strings.EqualFold(f.Source, "NVD") {
			return "desktop_application"
		}
		return "os_package"
	case strings.Contains(eco, "macos"), strings.Contains(eco, "brew"):
		// Homebrew and other macOS package managers ship applications and
		// libraries built by third parties, not by the OS vendor.
		return "desktop_application"
	case eco == "" || eco == "unknown":
		if strings.EqualFold(f.Source, "NVD") {
			return "desktop_application"
		}
		return ""
	default:
		return ""
	}
}

// Route decides who owns a finding.
//
// Precedence, per the requirements: an explicit asset ownership record wins; then
// the (configurable) category → team mapping; otherwise the item is unowned and goes
// to triage. It never defaults an unknown asset to the security team.
func (p Policy) Route(f model.Finding, own Ownership) (team, category string, triaged bool) {
	category = Category(f)
	if own.Status == "owned" && strings.TrimSpace(own.Team) != "" {
		return own.Team, category, false
	}
	if category == "" {
		return "", "", true
	}
	if team = p.teams()[category]; team != "" {
		return team, category, false
	}
	return "", category, true
}

// FindingKey is the stable identity of a finding within one asset. Remediation items
// are keyed by it, so a rescan updates the same item instead of creating another.
func FindingKey(asset string, f model.Finding) string {
	host := strings.TrimSpace(asset)
	if host == "" {
		host = strings.TrimSpace(f.Asset)
	}
	return model.FindingStableID(host, f)
}

// IsWindowsOSFinding reports whether a finding is a Windows OS servicing finding
// (detected from build or WUA evidence) rather than a desktop application.
func IsWindowsOSFinding(f model.Finding) bool {
	if !strings.EqualFold(strings.TrimSpace(f.Ecosystem), "Windows") {
		return false
	}
	for _, ev := range f.Evidence {
		switch strings.ToLower(strings.TrimSpace(ev.Kind)) {
		case "windows_build", "windows_update":
			return true
		}
	}
	return false
}

// SameLogicalFinding reports whether a stored remediation item represents this
// finding even when the finding key changed (legacy Windows items keyed by build
// before identity stabilisation).
func SameLogicalFinding(item Item, asset string, f model.Finding) bool {
	if FindingKey(asset, f) == item.FindingKey {
		return true
	}
	if !IsWindowsOSFinding(f) {
		return false
	}
	host := strings.TrimSpace(asset)
	if host == "" {
		host = strings.TrimSpace(f.Asset)
	}
	return strings.EqualFold(strings.TrimSpace(item.Asset), host) &&
		strings.EqualFold(strings.TrimSpace(item.VulnerabilityID), strings.TrimSpace(f.VulnerabilityID)) &&
		strings.EqualFold(strings.TrimSpace(item.Product), strings.TrimSpace(f.Product)) &&
		strings.EqualFold(strings.TrimSpace(item.Ecosystem), strings.TrimSpace(f.Ecosystem))
}

// ItemID is the deterministic idempotency key for an item.
func ItemID(findingKey string) string {
	sum := sha256.Sum256([]byte(findingKey))
	return "REM-" + hex.EncodeToString(sum[:8])
}

// FindingAsset returns the explicit remediation asset principal for a finding
// in a report.
//
//   - Endpoint/local reports belong to report.metadata.host; a finding naming a
//     different asset is a cross-host mismatch and must be rejected/quarantined.
//   - Network reports cover multiple targets: each finding is attributed to its
//     own discovered target host (or the report host when empty), and absence
//     reconciliation is not run across those unrelated hosts.
//   - SBOM/image reports belong to their single subject host.
func FindingAsset(report model.Report, f model.Finding) (string, error) {
	host := strings.TrimSpace(report.Metadata.Host)
	mode := strings.ToLower(strings.TrimSpace(report.Metadata.Mode))
	asset := strings.TrimSpace(f.Asset)
	if mode == "network" {
		if asset != "" {
			return asset, nil
		}
		if host != "" {
			return host, nil
		}
		return "", fmt.Errorf("network finding %s has no asset principal", strings.TrimSpace(f.VulnerabilityID))
	}
	if host == "" {
		return "", fmt.Errorf("report metadata.host is required to attribute findings")
	}
	if asset != "" && !strings.EqualFold(asset, host) {
		return "", fmt.Errorf("finding asset %q does not match report host %q", asset, host)
	}
	return host, nil
}

// relevant reports whether a finding should become work at all: "not affected" and
// suppressed records are evidence, not tasks.
func relevant(f model.Finding) bool {
	if f.Affected == model.ApplicabilityNotAffected {
		return false
	}
	return strings.TrimSpace(f.VulnerabilityID) != ""
}

// Apply folds a report's findings into the store.
//
// Idempotent by design: the item id is derived from the asset + finding identity, so
// reconciling the same report twice changes nothing, and a later report updates the
// existing item (last seen, versions, evidence) instead of adding a duplicate. A
// finding that reappears after being resolved reopens as "detected"; a false positive
// stays closed.
func (s *Store) Reconcile(report model.Report, policy Policy) (created, updated, reopened int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback()
	skip, err := s.reportIsStaleTx(ctx, tx, report)
	if err != nil {
		return 0, 0, 0, err
	}
	if skip {
		return 0, 0, 0, nil
	}
	created, updated, reopened, err = s.applyFindingsTx(ctx, tx, report, policy, s.now())
	if err != nil {
		return 0, 0, 0, err
	}
	if err := s.recordReportStateTx(ctx, tx, report); err != nil {
		return 0, 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, err
	}
	return created, updated, reopened, nil
}

// ReconcileReport applies a report's findings, its absence reconciliation for
// the supplied assets, and its ordering watermark in one transaction. Report
// ingestion uses this so a crash or error can never leave findings applied while
// absences are not (or vice versa), and so an older report can never advance
// absence decisions.
func (s *Store) ReconcileReport(ctx context.Context, report model.Report, assets []string, policy Policy) (created, updated, reopened int, moved []Item, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	defer tx.Rollback()
	skip, err := s.reportIsStaleTx(ctx, tx, report)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if skip {
		return 0, 0, 0, nil, nil
	}
	now := s.now()
	created, updated, reopened, err = s.applyFindingsTx(ctx, tx, report, policy, now)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	moved, err = s.applyAbsencesTx(ctx, tx, report, assets, policy, now)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if err := s.recordReportStateTx(ctx, tx, report); err != nil {
		return 0, 0, 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, nil, err
	}
	return created, updated, reopened, moved, nil
}

// applyFindingsTx validates every finding and folds the relevant ones into the
// transaction, idempotently by asset + finding identity.
func (s *Store) applyFindingsTx(ctx context.Context, q queryer, report model.Report, policy Policy, now time.Time) (created, updated, reopened int, err error) {
	// Validate every relevant finding before mutating anything: a mismatched
	// endpoint finding is quarantined instead of creating or moving work on
	// another host, and no partial reconcile is ever committed.
	assetsByFinding := make([]string, len(report.Findings))
	for i, f := range report.Findings {
		if !relevant(f) {
			continue
		}
		asset, aerr := FindingAsset(report, f)
		if aerr != nil {
			return 0, 0, 0, aerr
		}
		assetsByFinding[i] = asset
	}
	for i, f := range report.Findings {
		if !relevant(f) {
			continue
		}
		asset, cerr := s.canonicalAssetQ(ctx, q, assetsByFinding[i])
		if cerr != nil {
			return 0, 0, 0, cerr
		}
		own, ownErr := s.ownershipQ(ctx, q, asset)
		if ownErr != nil {
			return 0, 0, 0, ownErr
		}
		key := FindingKey(asset, f)
		id := ItemID(key)

		existing, getErr := s.getItemQ(ctx, q, id)
		if getErr != nil && !isNotFound(getErr) {
			return 0, 0, 0, getErr
		}
		if existing == nil && IsWindowsOSFinding(f) {
			// Reuse a legacy item whose key included a previous build number so a
			// Windows update install/uninstall never creates a duplicate work item.
			legacyID, lookupErr := s.windowsItemIDForQ(ctx, q, asset, f)
			if lookupErr != nil {
				return 0, 0, 0, lookupErr
			}
			if legacyID != "" {
				existing, getErr = s.getItemQ(ctx, q, legacyID)
				if getErr != nil && !isNotFound(getErr) {
					return 0, 0, 0, getErr
				}
			}
		}

		team, category, triaged := policy.Route(f, own)
		due, sev := policy.DueAt(now, f, own)
		priority := policy.Priority(f, own)
		evidence := evidenceFor(f)

		if existing == nil {
			state := StateAssigned
			owner := own.Owner
			if triaged || team == "" {
				state = StateAwaitingOwnership
				owner = ""
			}
			item := Item{
				ID: id, Asset: asset, FindingKey: key,
				VulnerabilityID: f.VulnerabilityID, Product: f.Product,
				InstalledVersion: f.InstalledVersion, Ecosystem: f.Ecosystem,
				Severity: sev, Category: category, EvidenceScope: string(model.FindingEvidenceScope(f)),
				Team: team, Owner: owner,
				State: state, Priority: priority, DueAt: due,
				FixedVersion: f.FixedVersion, Remediation: f.Remediation,
				Evidence: evidence, ReportID: report.ReportID,
				FirstSeen: now, LastSeen: now, UpdatedAt: now,
			}
			if err := s.insertQ(ctx, q, item); err != nil {
				return created, updated, reopened, err
			}
			created++
			continue
		}

		// Existing item: refresh the evidence, keep the human decisions.
		item := *existing
		item.LastSeen = now
		item.UpdatedAt = now
		item.ReportID = report.ReportID
		// Migrate a legacy build-keyed item to the stable logical key, and keep the
		// latest detected build for display without changing its item id.
		item.FindingKey = key
		item.InstalledVersion = f.InstalledVersion
		item.Severity = sev
		item.Priority = priority
		item.FixedVersion = f.FixedVersion
		item.Remediation = f.Remediation
		item.Evidence = evidence
		item.EvidenceScope = string(model.FindingEvidenceScope(f))
		if item.Team == "" && team != "" {
			item.Team = team
			if item.State == StateAwaitingOwnership {
				item.State = StateAssigned
				if item.Owner == "" {
					item.Owner = own.Owner
				}
			}
		}
		if item.DueAt == nil && due != nil {
			item.DueAt = due
		}
		// Reappearance after closure OR during verification: a finding seen
		// again is evidence the fix did not hold, so reopen regardless of
		// how far toward resolution the item had travelled. The history
		// note keeps the trail.
		if item.State == StateResolved || item.State == StateRiskAccepted ||
			item.State == StatePendingVerification || item.State == StateApplied {
			item.State = StateDetected
			item.Notes = strings.TrimSpace("reopened: still present in " + report.ReportID + " " + item.Notes)
			reopened++
		}
		if err := s.updateQ(ctx, q, item); err != nil {
			return created, updated, reopened, err
		}
		updated++
	}
	return created, updated, reopened, nil
}

// evidenceFor is the one-line justification stored with the item: what was seen and
// what fixes it, without leaking scanner internals into the work item.
func evidenceFor(f model.Finding) string {
	parts := []string{strings.ToLower(strings.TrimSpace(f.Severity))}
	if f.FixedVersion != "" {
		parts = append(parts, "fixed in "+f.FixedVersion)
	} else {
		parts = append(parts, "no fixed version published")
	}
	if f.CISAKEV || f.KEV != nil {
		parts = append(parts, "known exploited")
	}
	if f.Confidence != "" {
		parts = append(parts, "confidence "+string(f.Confidence))
	}
	return strings.Join(parts, " · ")
}

// String forms are used in error messages and logs.
func (s State) String() string { return string(s) }

// ValidateState turns an untrusted string into a State.
func ValidateState(raw string) (State, error) {
	candidate := State(strings.ToLower(strings.TrimSpace(raw)))
	if !ValidState(candidate) {
		return "", fmt.Errorf("unknown remediation state %q", raw)
	}
	return candidate, nil
}

// IsTerminal reports whether a state means "no further work expected".
func IsTerminal(st State) bool { return terminal(st) }
