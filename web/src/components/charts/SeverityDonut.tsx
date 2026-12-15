import { severityLabel } from "../../lib/format";
import { cn } from "../../lib/cn";

/**
 * Severity distribution as a ring with the total in the middle.
 *
 * Pure SVG, no charting dependency: a ring and a legend are a few hundred bytes, while a chart
 * library is tens of kilobytes plus a licence and an audit to keep. Every segment is also a
 * labelled row in the legend, so meaning never depends on distinguishing colours — the numbers
 * are present as text for screen readers too.
 */
export type SeverityRow = { key: string; count: number };

const COLOURS: Record<string, string> = {
  critical: "var(--ring-critical)",
  high: "var(--ring-high)",
  medium: "var(--ring-medium)",
  low: "var(--ring-low)",
  unknown: "var(--ring-unknown)",
};

export function SeverityDonut({
  rows,
  onSelect,
  active,
  label = "Findings by severity",
}: {
  rows: SeverityRow[];
  onSelect?: (severity: string) => void;
  active?: string;
  label?: string;
}) {
  const total = rows.reduce((n, r) => n + r.count, 0);
  const radius = 56;
  const circumference = 2 * Math.PI * radius;

  let offset = 0;
  const arcs = rows
    .filter((r) => r.count > 0)
    .map((r) => {
      const dash = (total === 0 ? 0 : r.count / total) * circumference;
      const gap = dash === circumference ? 0 : Math.min(3, dash * 0.15);
      const arc = { ...r, dash: dash - gap, offset };
      offset += dash;
      return arc;
    });

  return (
    <div className="severity-distribution flex flex-wrap items-center justify-center gap-x-6 gap-y-2">
      <div className="severity-ring relative size-[10.5rem] shrink-0">
        <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90" role="img" aria-label={`${label}: ${total} total`}>
          <circle cx="70" cy="70" r={radius} fill="none" stroke="var(--surface-3)" strokeWidth="16" />
          {arcs.map((arc) => (
            <circle
              key={arc.key}
              cx="70"
              cy="70"
              r={radius}
              fill="none"
              stroke={COLOURS[arc.key] ?? "var(--ring-unknown)"}
              strokeWidth={active && active !== arc.key ? 10 : 16}
              strokeDasharray={`${arc.dash} ${circumference - arc.dash}`}
              strokeDashoffset={-arc.offset}
              className="transition-all duration-500"
              style={{ opacity: active && active !== arc.key ? 0.35 : 1 }}
            />
          ))}
        </svg>
        <div className="pointer-events-none absolute inset-0 grid place-content-center text-center">
          <span className="num text-[1.75rem] font-bold leading-none tracking-[-0.04em]">{total}</span>
          <span className="mt-1 text-xs font-medium text-muted">findings</span>
        </div>
      </div>

      <ul className="min-w-[11rem] flex-1 space-y-0.5">
        {rows.map((r) => {
          const pct = total === 0 ? 0 : Math.round((r.count / total) * 100);
          const inner = (
            <>
              <span className="flex items-center gap-2 truncate">
                <span
                  className="size-2.5 shrink-0 rounded-full"
                  style={{ background: COLOURS[r.key] ?? "var(--ring-unknown)" }}
                  aria-hidden="true"
                />
                {severityLabel[r.key as keyof typeof severityLabel] ?? r.key}
              </span>
              <span className="num flex items-center text-right font-semibold text-fg">
                {r.count} <span className="w-14 text-xs font-normal text-subtle">{pct}%</span>
              </span>
            </>
          );
          return (
            <li key={r.key}>
              {onSelect ? (
                <button
                  type="button"
                  onClick={() => onSelect(r.key)}
                  aria-pressed={active === r.key}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-[0.8125rem] transition-colors",
                    active === r.key ? "bg-accent-soft text-accent" : "hover:bg-surface-2",
                  )}
                >
                  {inner}
                </button>
              ) : (
                <span className="flex items-center justify-between gap-3 px-1.5 py-1 text-xs">{inner}</span>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
