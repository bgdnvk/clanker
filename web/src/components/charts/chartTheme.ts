/**
 * Shared chart palette. Overview charts and the asset trend line use the same
 * theme variables so severity meaning and visual weight stay consistent in
 * light and dark mode without introducing a charting dependency.
 */
export const severityColor: Record<string, string> = {
  critical: "var(--ring-critical)",
  high: "var(--ring-high)",
  medium: "var(--ring-medium)",
  low: "var(--ring-low)",
  unknown: "var(--ring-unknown)",
  none: "var(--ring-unknown)",
  informational: "var(--ring-unknown)",
};

export const chartColors = {
  total: "var(--chart-1)",
  grid: "var(--chart-grid)",
  accent: "var(--accent)",
  muted: "var(--fg-muted)",
  subtle: "var(--fg-subtle)",
};
