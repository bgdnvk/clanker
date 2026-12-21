package assess

import (
	"context"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestCleanWUANoteRequiresCompleteBuildAndNoHiddenUpdates(t *testing.T) {
	db := msrcPatched24H2DB(t)
	// Malformed build: WUA says no missing updates, but build analysis is
	// invalid, so the clean note must not overclaim.
	inv := windowsInventory()
	inv.Windows.MissingUpdates = nil
	inv.Windows.Build = "not-a-build"
	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(res.Notes, " ")
	if strings.Contains(notes, "no missing security updates") {
		t.Fatalf("malformed build still produced clean WUA note: %v", res.Notes)
	}

	// Hidden updates are excluded from WUA applicability; the clean note must
	// disappear and the exclusion must be disclosed.
	inv = windowsInventory()
	inv.Windows.MissingUpdates = nil
	inv.Windows.HiddenUpdates = []string{"Hidden Security Update KB9999999"}
	res, err = (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	notes = strings.Join(res.Notes, " ")
	if strings.Contains(notes, "no missing security updates") {
		t.Fatalf("hidden updates still produced clean WUA note: %v", res.Notes)
	}
	if res.Diagnostics.HiddenUpdateCount != 1 {
		t.Fatalf("hidden update count = %d", res.Diagnostics.HiddenUpdateCount)
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "hidden Windows update") {
		t.Fatalf("hidden-update exclusion not disclosed: %v", res.Limitations)
	}

	// A complete build analysis with no uncertainty still produces the note.
	inv = windowsInventory()
	inv.Windows.MissingUpdates = nil
	res, err = (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "no missing security updates") {
		t.Fatalf("complete patched host missing clean note: %v", res.Notes)
	}
	if res.Diagnostics.HiddenUpdateCount != 0 {
		t.Fatalf("unexpected hidden count: %+v", res.Diagnostics)
	}
	_ = model.ApplicabilityConfirmed
}
