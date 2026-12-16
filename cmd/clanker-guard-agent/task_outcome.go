package main

import "strings"

// taskOutcome maps a finished scan's coverage verdict to the task outcome.
// Only a report that explicitly declares complete coverage can succeed. An
// absent verdict (an older producer) and an incomplete one both fail, with the
// reasons, because a scan that did not cover what it was asked to is not a
// successful assessment.
func taskOutcome(complete *bool, reasons []string) (status, note string) {
	if complete != nil && *complete {
		return "done", "scan finished"
	}
	if len(reasons) == 0 {
		return "failed", "incomplete: the producer did not state coverage; the partial report is stored as evidence"
	}
	note = "incomplete: " + strings.Join(reasons, "; ")
	if len(note) > 480 {
		note = note[:480] + "..."
	}
	return "failed", note
}
