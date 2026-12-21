package intel

import "testing"

func TestNormalizeSeverityWordImportantIsHigh(t *testing.T) {
	cases := map[string]string{
		"Critical": "critical", "Important": "high", "High": "high", "Moderate": "medium",
		"Medium": "medium", "Low": "low", "Minor": "low", "None": "none",
	}
	for word, want := range cases {
		if got := NormalizeSeverityWord(word); got != want {
			t.Fatalf("NormalizeSeverityWord(%q) = %q, want %q", word, got, want)
		}
	}
}
