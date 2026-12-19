package model

import "strings"

// EvidenceScope names the category of evidence a conclusion depends on. A
// report can be complete for one scope and incomplete for another (for example
// a Windows Update Agent failure does not invalidate application correlation).
type EvidenceScope string

const (
	// EvidenceScopePackages covers package/advisory correlation (OSV, distro
	// trackers, SBOM components and container packages).
	EvidenceScopePackages EvidenceScope = "packages"
	// EvidenceScopeApplications covers NVD/CPE application correlation.
	EvidenceScopeApplications EvidenceScope = "applications"
	// EvidenceScopeWindowsUpdates covers Windows Update Agent servicing checks.
	EvidenceScopeWindowsUpdates EvidenceScope = "windows_updates"
	// EvidenceScopeWindowsBuild covers independent OS build/UBR and installed
	// update correlation against Microsoft fixed-build advisories. It is separate
	// from windows_updates so an unavailable WUA does not block build-based
	// conclusions (and vice versa).
	EvidenceScopeWindowsBuild EvidenceScope = "windows_build"
	// EvidenceScopeNetwork covers network discovery and service correlation.
	EvidenceScopeNetwork EvidenceScope = "network"
	// EvidenceScopeUnknown is used when evidence cannot be attributed. A
	// scoped report never treats an unknown scope as complete.
	EvidenceScopeUnknown EvidenceScope = "unknown"
)

// ScopeCompleteness is the verdict for one evidence scope.
type ScopeCompleteness struct {
	Complete bool     `json:"complete"`
	Reasons  []string `json:"reasons,omitempty"`
}

// OrderedScopes returns the deterministic order used when reporting or
// flattening scope verdicts.
func OrderedScopes() []EvidenceScope {
	return []EvidenceScope{
		EvidenceScopePackages,
		EvidenceScopeWindowsBuild,
		EvidenceScopeWindowsUpdates,
		EvidenceScopeApplications,
		EvidenceScopeNetwork,
	}
}

// FindingEvidenceScope attributes a finding to the evidence that supports it.
func FindingEvidenceScope(f Finding) EvidenceScope {
	for _, ev := range f.Evidence {
		if strings.EqualFold(strings.TrimSpace(ev.Kind), "windows_build") {
			return EvidenceScopeWindowsBuild
		}
	}
	for _, ev := range f.Evidence {
		if strings.EqualFold(strings.TrimSpace(ev.Kind), "windows_update") {
			return EvidenceScopeWindowsUpdates
		}
	}
	// Network configuration observations carry their own source/ecosystem; NVD
	// service matches use the NVD ecosystem marker (netscan.EcosystemNVD).
	if strings.EqualFold(strings.TrimSpace(f.Ecosystem), "NVD") ||
		strings.EqualFold(strings.TrimSpace(f.Ecosystem), "network-service") ||
		strings.EqualFold(strings.TrimSpace(f.Ecosystem), "network") {
		return EvidenceScopeNetwork
	}
	return scopeFromEcosystemAndSource(f.Ecosystem, f.Source)
}

// EvidenceScopeFromItem derives the scope for a stored remediation item, whose
// original finding is no longer available. Current items also carry an explicit
// scope; this fallback keeps pre-scope items deterministic.
func EvidenceScopeFromItem(ecosystem, category string) EvidenceScope {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "desktop_application":
		return EvidenceScopeApplications
	case "os_package":
		if strings.Contains(strings.ToLower(ecosystem), "windows") {
			// Legacy Windows work items came from WUA-only findings and have no
			// build-scope evidence; keep their conservative WUA scope.
			return EvidenceScopeWindowsUpdates
		}
		return EvidenceScopePackages
	case "app_dependency", "container_image", "cloud_config", "infrastructure":
		return EvidenceScopePackages
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	switch {
	case eco == "" || eco == "unknown":
		return EvidenceScopeUnknown
	case eco == "nvd" || eco == "network" || eco == "network-service":
		return EvidenceScopeNetwork
	case strings.Contains(eco, "windows"):
		return EvidenceScopeWindowsUpdates
	default:
		return scopeFromEcosystemAndSource(ecosystem, "")
	}
}

func scopeFromEcosystemAndSource(ecosystem, source string) EvidenceScope {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	src := strings.ToLower(strings.TrimSpace(source))
	switch {
	case src == "microsoft security update guide":
		return EvidenceScopeWindowsUpdates
	case src == "network assessment":
		return EvidenceScopeNetwork
	case src == "nvd":
		return EvidenceScopeApplications
	case strings.Contains(eco, "windows"):
		// Windows findings not attributed to NVD are servicing findings.
		return EvidenceScopeWindowsUpdates
	case eco == "" || eco == "unknown":
		return EvidenceScopeUnknown
	default:
		return EvidenceScopePackages
	}
}

// ScopeVerdict reports whether this report's evidence for scope is complete
// enough to support a conclusion. Reports without scoped metadata keep the
// legacy whole-report behaviour; a scoped report never treats a missing scope
// as complete.
func (m ScanMetadata) ScopeVerdict(scope EvidenceScope) (bool, []string) {
	if len(m.EvidenceCompleteness) == 0 {
		return m.legacyVerdict()
	}
	rec, ok := m.EvidenceCompleteness[string(scope)]
	if !ok {
		if scope == EvidenceScopeUnknown {
			return m.legacyVerdict()
		}
		return false, []string{"no completeness record for " + string(scope) + " evidence"}
	}
	if rec.Complete {
		return true, nil
	}
	reasons := rec.Reasons
	if len(reasons) == 0 {
		reasons = []string{string(scope) + " evidence is incomplete"}
	}
	return false, reasons
}

// ScopeComplete is the boolean form of ScopeVerdict.
func (m ScanMetadata) ScopeComplete(scope EvidenceScope) bool {
	ok, _ := m.ScopeVerdict(scope)
	return ok
}

// AllScopesComplete reports whether the report declared complete evidence for
// every scope it recorded. Legacy reports use the whole-report verdict.
func (m ScanMetadata) AllScopesComplete() bool {
	if len(m.EvidenceCompleteness) == 0 {
		ok, _ := m.legacyVerdict()
		return ok
	}
	for _, rec := range m.EvidenceCompleteness {
		if !rec.Complete {
			return false
		}
	}
	return true
}

func (m ScanMetadata) legacyVerdict() (bool, []string) {
	if m.Complete != nil && *m.Complete && len(m.Errors) == 0 && len(m.IncompleteReasons) == 0 {
		return true, nil
	}
	reasons := append([]string(nil), m.IncompleteReasons...)
	if len(reasons) == 0 {
		reasons = append(reasons, m.Errors...)
	}
	if m.Complete == nil {
		if len(reasons) == 0 {
			reasons = append(reasons, "coverage not declared by the producer")
		}
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "evidence is incomplete")
	}
	return false, reasons
}
