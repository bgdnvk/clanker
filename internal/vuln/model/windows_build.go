package model

import (
	"fmt"
	"strconv"
	"strings"
)

// WindowsBuild is a parsed Windows OS build (major.minor.build.UBR).
type WindowsBuild struct {
	Major    int
	Minor    int
	Build    int
	Revision int
	// HasRevision is true when the source carried a UBR (4th component).
	HasRevision bool
	// Raw preserves the source string for display and evidence.
	Raw string
}

// ParseWindowsBuild parses "10.0.22631.6199" (or a 3-part build). It refuses
// malformed values so callers never compare nonsense build numbers.
func ParseWindowsBuild(raw string) (WindowsBuild, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return WindowsBuild{}, fmt.Errorf("Windows build is empty")
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return WindowsBuild{}, fmt.Errorf("Windows build %q is not major.minor.build[.UBR]", raw)
	}
	nums := make([]int, len(parts))
	for i, part := range parts {
		if part == "" {
			return WindowsBuild{}, fmt.Errorf("Windows build %q has an empty component", raw)
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return WindowsBuild{}, fmt.Errorf("Windows build %q has a non-numeric component", raw)
		}
		nums[i] = n
	}
	if nums[0] == 0 || nums[2] == 0 {
		return WindowsBuild{}, fmt.Errorf("Windows build %q has an invalid version component", raw)
	}
	b := WindowsBuild{Major: nums[0], Minor: nums[1], Build: nums[2], Raw: raw}
	if len(nums) == 4 {
		b.Revision = nums[3]
		b.HasRevision = true
	}
	return b, nil
}

// String renders the canonical build, including UBR when known.
func (b WindowsBuild) String() string {
	if b.HasRevision {
		return fmt.Sprintf("%d.%d.%d.%d", b.Major, b.Minor, b.Build, b.Revision)
	}
	return fmt.Sprintf("%d.%d.%d", b.Major, b.Minor, b.Build)
}

// Compare compares two builds numerically. A missing revision on either side is
// treated as zero; callers that need revision-level certainty should require
// HasRevision on both values.
func (b WindowsBuild) Compare(other WindowsBuild) int {
	for _, pair := range [][2]int{
		{b.Major, other.Major}, {b.Minor, other.Minor},
		{b.Build, other.Build}, {b.Revision, other.Revision},
	} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	return 0
}

// AtLeast reports whether b is equal to or newer than other.
func (b WindowsBuild) AtLeast(other WindowsBuild) bool {
	return b.Compare(other) >= 0
}

// EffectiveBuild returns the full build string, preferring the canonical Build
// field and composing from structured fields for newer agents when needed.
func (s WindowsState) EffectiveBuild() string {
	if v := strings.TrimSpace(s.Build); v != "" {
		return v
	}
	if strings.TrimSpace(s.BuildNumber) == "" {
		return ""
	}
	raw := fmt.Sprintf("%d.%d.%s", s.Major, s.Minor, strings.TrimSpace(s.BuildNumber))
	if s.UBR > 0 {
		raw += fmt.Sprintf(".%d", s.UBR)
	}
	return raw
}
