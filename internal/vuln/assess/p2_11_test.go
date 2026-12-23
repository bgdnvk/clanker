package assess

import (
	"context"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestPartialBinaryInstallIsDetectedAndFlagged(t *testing.T) {
	db := msrcPatched24H2DB(t)
	inv := windowsInventory()
	inv.Windows.MissingUpdates = nil
	inv.Windows.BinaryVersions = []model.WindowsBinaryVersion{
		{Name: "System32\\ntdll.dll", FileVersion: "10.0.26100.1742 (WinBuild.160101.0800)"},
		{Name: "System32\\kernel32.dll", FileVersion: "10.0.19045.1000 (WinBuild.160101.0800)"},
	}
	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Diagnostics.PartialInstallDetected || len(res.Diagnostics.BinaryVersionMismatches) != 1 {
		t.Fatalf("partial install not detected: %+v", res.Diagnostics)
	}
	joined := strings.Join(res.Limitations, " ")
	if !strings.Contains(joined, "partial-install check") || !strings.Contains(joined, "kernel32.dll") {
		t.Fatalf("partial install not disclosed: %v", res.Limitations)
	}
	if res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatal("partial binary install must make build evidence incomplete")
	}
	if strings.Contains(strings.Join(res.Notes, " "), "no missing security updates") {
		t.Fatalf("partial install produced clean note: %v", res.Notes)
	}
	// Matching binary versions do not flag a partial install.
	inv.Windows.BinaryVersions = []model.WindowsBinaryVersion{
		{Name: "System32\\ntdll.dll", FileVersion: "10.0.26100.1742 (WinBuild.160101.0800)"},
	}
	res, err = (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil || res.Diagnostics.PartialInstallDetected {
		t.Fatalf("matching binaries flagged partial install: %+v err=%v", res.Diagnostics, err)
	}
	// A same-branch binary with an older component revision is normal: Windows
	// services components independently and they do not all match the OS UBR.
	inv.Windows.BinaryVersions = []model.WindowsBinaryVersion{
		{Name: "System32\\ntdll.dll", FileVersion: "10.0.26100.1000 (WinBuild.160101.0800)"},
	}
	res, err = (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil || res.Diagnostics.PartialInstallDetected {
		t.Fatalf("same-branch older component revision flagged partial install: %+v err=%v", res.Diagnostics, err)
	}
	if !res.Completeness[model.EvidenceScopeWindowsBuild].Complete {
		t.Fatalf("same-branch older component revision made build evidence incomplete: %+v", res.Completeness)
	}
}

func TestWindowsAssessmentDeclaresKnownLimitationsAndPendingReboot(t *testing.T) {
	db := msrcPatched24H2DB(t)
	inv := windowsInventory()
	inv.Windows.MissingUpdates = nil
	inv.Windows.PendingReboot = true
	inv.Windows.PendingReasons = []string{"Windows Update reboot required"}
	inv.Windows.OfflineCatalogUsed = true
	inv.Windows.OfflineCatalogPath = "/var/lib/clanker/wsusscn2.cab"
	res, err := (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Diagnostics.PendingReboot || !res.Diagnostics.OfflineCatalogUsed || len(res.Diagnostics.PendingReasons) != 1 {
		t.Fatalf("diagnostics pending/offline = %+v", res.Diagnostics)
	}
	joined := strings.Join(res.Limitations, " ")
	for _, needle := range []string{
		"pending reboot",
		"offline catalog",
		"Windows Update history is bounded",
		"non-OS Windows updates",
		"per-binary verification",
	} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("known limitation %q missing from assessment limitations: %v", needle, res.Limitations)
		}
	}
	// When no offline catalog is used, the limitation explicitly says so.
	inv.Windows.OfflineCatalogUsed = false
	res, err = (&WindowsAssessor{DB: db}).Assess(context.Background(), inv, "win01")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "offline wsusscn2.cab catalog applicability was not used") {
		t.Fatalf("offline catalog absence not disclosed: %v", res.Limitations)
	}
}

func TestBinaryChecksUnderstandWindowsEnablementBases(t *testing.T) {
	build, _ := model.ParseWindowsBuild("10.0.22631.6199")
	// Normal Windows 11 23H2 shares 22621 base binaries; matching revision is fine.
	if mm := binaryVersionMismatches([]model.WindowsBinaryVersion{{
		Name: "System32\\ntdll.dll", FileVersion: "10.0.22621.6199 (WinBuild.160101.0800)",
	}}, build); len(mm) != 0 {
		t.Fatalf("normal 23H2 enablement binary flagged: %v", mm)
	}
	// winver.exe is intentionally static on Windows and must never be flagged.
	if mm := binaryVersionMismatches([]model.WindowsBinaryVersion{{
		Name: "System32\\winver.exe", FileVersion: "10.0.22621.1",
	}}, build); len(mm) != 0 {
		t.Fatalf("static winver.exe flagged: %v", mm)
	}
	// Component revisions are serviced independently; a same-branch binary whose
	// revision is older than the OS UBR is normal (KB5068865 ships kernel32
	// 10.0.22621.5415 on OS build 22631.6199).
	if mm := binaryVersionMismatches([]model.WindowsBinaryVersion{
		{Name: "System32\\kernel32.dll", FileVersion: "10.0.22621.5624 (WinBuild.160101.0800)"},
		{Name: "System32\\kernelbase.dll", FileVersion: "10.0.22621.5624 (WinBuild.160101.0800)"},
		{Name: "System32\\ntdll.dll", FileVersion: "10.0.22621.5624 (WinBuild.160101.0800)"},
	}, build); len(mm) != 0 {
		t.Fatalf("same-branch older component revisions flagged: %v", mm)
	}
	// A genuinely different build branch is still detected.
	if mm := binaryVersionMismatches([]model.WindowsBinaryVersion{{
		Name: "System32\\kernel32.dll", FileVersion: "10.0.19045.5624",
	}}, build); len(mm) != 1 {
		t.Fatalf("cross-branch binary not flagged: %v", mm)
	}
}
