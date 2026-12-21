package model

import "strings"

// EffectiveApplicability returns the verdict a view should treat as current.
// An analyst correction overrides the scanner's record without rewriting the
// underlying evidence; an empty correction leaves the scanner verdict intact.
func EffectiveApplicability(scanner, analyst string) string {
	if a := strings.TrimSpace(analyst); a != "" {
		return a
	}
	return strings.TrimSpace(scanner)
}

// IsActionableApplicability is the single definition of "actionable" used by
// reports, overview metrics, asset lists, and the web UI. A probable finding
// is actionable; potential and needs_investigation are not yet confirmed.
func IsActionableApplicability(applicability string) bool {
	switch strings.TrimSpace(applicability) {
	case string(ApplicabilityConfirmed), string(ApplicabilityValidated), string(ApplicabilityProbable):
		return true
	}
	return false
}

// IsNotAffectedApplicability reports whether a verdict explicitly excludes the
// finding from active risk counts and KEV summaries.
func IsNotAffectedApplicability(applicability string) bool {
	return strings.TrimSpace(applicability) == string(ApplicabilityNotAffected)
}

// IsActionableFinding applies the shared rule to a finding.
func IsActionableFinding(f Finding) bool {
	return IsActionableApplicability(string(f.Affected))
}
