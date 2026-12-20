package model

import "testing"

func TestParseWindowsBuild(t *testing.T) {
	b, err := ParseWindowsBuild("10.0.22631.6199")
	if err != nil {
		t.Fatal(err)
	}
	if b.Major != 10 || b.Minor != 0 || b.Build != 22631 || b.Revision != 6199 || !b.HasRevision {
		t.Fatalf("parsed = %+v", b)
	}
	if b.String() != "10.0.22631.6199" {
		t.Fatalf("String = %q", b.String())
	}
	older, _ := ParseWindowsBuild("10.0.22631.5982")
	if !b.AtLeast(older) || older.AtLeast(b) {
		t.Fatal("build comparison is wrong")
	}
	equal, _ := ParseWindowsBuild("10.0.22631.6199")
	if b.Compare(equal) != 0 {
		t.Fatal("equal builds must compare equal")
	}
	for _, bad := range []string{"", "22631", "10.0", "10.x.22631.1", "10.0.22631.nope", "0.0.1.1", "10.0.0.1", "10.0.22631.1.2"} {
		if _, err := ParseWindowsBuild(bad); err == nil {
			t.Fatalf("ParseWindowsBuild(%q) should fail", bad)
		}
	}
}

func TestWindowsStateEffectiveBuild(t *testing.T) {
	if got := (WindowsState{Build: "10.0.22631.6199"}).EffectiveBuild(); got != "10.0.22631.6199" {
		t.Fatalf("Build field preferred, got %q", got)
	}
	if got := (WindowsState{Major: 10, Minor: 0, BuildNumber: "22631", UBR: 6199}).EffectiveBuild(); got != "10.0.22631.6199" {
		t.Fatalf("composed build = %q", got)
	}
	if got := (WindowsState{}).EffectiveBuild(); got != "" {
		t.Fatalf("empty state build = %q", got)
	}
}

func TestWindowsFindingFingerprintStableAcrossBuilds(t *testing.T) {
	a := Finding{Ecosystem: "Windows", Product: "Windows 11 Pro", InstalledVersion: "10.0.22631.6199",
		VulnerabilityID: "CVE-2025-59505", IdentityKey: "windows-os"}
	b := a
	b.InstalledVersion = "10.0.22631.5982"
	if FindingFingerprint(a) != FindingFingerprint(b) {
		t.Fatal("Windows OS finding fingerprint changed when the build changed")
	}
	c := a
	c.VulnerabilityID = "CVE-2025-59506"
	if FindingFingerprint(a) == FindingFingerprint(c) {
		t.Fatal("different CVEs must have different fingerprints")
	}
	// Findings without IdentityKey keep version-based identity.
	d := Finding{Ecosystem: "Ubuntu", Product: "openssl", InstalledVersion: "3.0.1", VulnerabilityID: "CVE-1"}
	e := d
	e.InstalledVersion = "3.0.2"
	if FindingFingerprint(d) == FindingFingerprint(e) {
		t.Fatal("non-identity findings must remain version-scoped")
	}
}
