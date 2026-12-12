package scan

import (
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// TestCompletenessOfRequiresEveryRequiredCheck pins the coverage verdict. An
// optional skip is not a reason; a required check that did not run is. A
// Windows host whose Update Agent did not run is a required gap: its missing
// security updates were never assessed.
func TestCompletenessOfRequiresEveryRequiredCheck(t *testing.T) {
	ok := &model.WindowsState{WUAStatus: "ok"}
	cases := []struct {
		name       string
		incomplete bool
		errs       []string
		win        *model.WindowsState
		want       bool
		reason     string
	}{
		{name: "everything ran", want: true},
		{name: "non-windows host, nothing failed", win: nil, want: true},
		{name: "windows update agent ran", win: ok, want: true},
		{name: "pipeline reported incomplete", incomplete: true, want: false, reason: "incomplete run"},
		{name: "a recorded error", errs: []string{"history write failed"}, want: false, reason: "error: history write failed"},
		{name: "windows update agent did not run", win: &model.WindowsState{WUAStatus: ""}, want: false,
			reason: "Windows Update Agent did not run"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reasons := completenessOf(tc.incomplete, tc.errs, tc.win)
			if got != tc.want {
				t.Fatalf("complete = %v, want %v (reasons %v)", got, tc.want, reasons)
			}
			if tc.reason != "" && !strings.Contains(strings.Join(reasons, " | "), tc.reason) {
				t.Fatalf("reasons %v do not explain %q", reasons, tc.reason)
			}
			if got && len(reasons) != 0 {
				t.Fatalf("a complete verdict must carry no reasons: %v", reasons)
			}
		})
	}
}

// TestIncompleteReportCannotResolveFindings: a partial assessment keeps its new
// observations but may not claim that an earlier finding is resolved.
func TestIncompleteReportCannotResolveFindings(t *testing.T) {
	rep := model.Report{Delta: &model.Delta{NewFindings: []string{"F-NEW"}, ResolvedFindings: []string{"F-GONE"}}}
	applyCompleteness(&rep, false, []string{"the Windows Update Agent did not run"})
	if rep.Delta.ResolvedFindings != nil {
		t.Fatalf("an incomplete report resolved %v", rep.Delta.ResolvedFindings)
	}
	if len(rep.Delta.NewFindings) != 1 {
		t.Fatalf("new observations dropped: %v", rep.Delta.NewFindings)
	}
	if rep.Metadata.Complete == nil || *rep.Metadata.Complete {
		t.Fatal("the verdict must be recorded as incomplete")
	}
	complete := model.Report{Delta: &model.Delta{ResolvedFindings: []string{"F-GONE"}}}
	applyCompleteness(&complete, true, nil)
	if len(complete.Delta.ResolvedFindings) != 1 {
		t.Fatal("a complete report must keep its resolutions")
	}
}
