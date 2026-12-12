package main

import (
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

// TestTaskOutcomeRequiresDeclaredCompleteCoverage pins the completion verdict:
// only an explicitly complete report succeeds; an incomplete one fails and
// names its reasons; an absent verdict is never success.
func TestTaskOutcomeRequiresDeclaredCompleteCoverage(t *testing.T) {
	if s, _ := taskOutcome(boolPtr(true), nil); s != "done" {
		t.Fatalf("complete report: status = %q, want done", s)
	}
	s, note := taskOutcome(boolPtr(false), []string{"the Windows Update Agent did not run"})
	if s != "failed" || !strings.Contains(note, "Windows Update Agent did not run") {
		t.Fatalf("incomplete report: status=%q note=%q", s, note)
	}
	if s, note := taskOutcome(nil, nil); s != "failed" || !strings.Contains(note, "did not state coverage") {
		t.Fatalf("absent verdict must not succeed: status=%q note=%q", s, note)
	}
	long := make([]string, 60)
	for i := range long {
		long[i] = "a reason that is long enough to push the note past its bound"
	}
	if _, note := taskOutcome(boolPtr(false), long); len(note) > 485 {
		t.Fatalf("note not bounded: %d bytes", len(note))
	}
}
