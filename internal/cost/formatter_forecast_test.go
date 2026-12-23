package cost

import (
	"strings"
	"testing"
	"time"
)

func TestForecastConfidenceRenderedAsPercentage(t *testing.T) {
	f := NewFormatter("table", false)
	forecast := &CostForecast{Confidence: defaultForecastConfidence}

	got, err := f.FormatForecast(forecast)
	if err != nil {
		t.Fatalf("FormatForecast: %v", err)
	}
	if !strings.Contains(got, "80.0%") || strings.Contains(got, "8000") {
		t.Errorf("expected confidence 80.0%%, got %q", got)
	}

	summary := &CostSummary{
		Period:   CostPeriod{StartDate: time.Now().AddDate(0, 0, -7), EndDate: time.Now()},
		Currency: "USD",
		Forecast: forecast,
	}
	got, err = f.FormatSummary(summary)
	if err != nil {
		t.Fatalf("FormatSummary: %v", err)
	}
	if !strings.Contains(got, "80.0%") || strings.Contains(got, "8000") {
		t.Errorf("expected confidence 80.0%%, got %q", got)
	}
}
