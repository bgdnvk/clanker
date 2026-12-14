import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "../lib/router";
import { cn } from "../lib/cn";
import { InfoTooltip } from "./ui/InfoTooltip";

/**
 * One headline number, its meaning, and the way to act on it.
 *
 * A trend is shown only when a real comparison exists. Passing nothing is better than inventing
 * a percentage from a snapshot.
 */
export function MetricCard({
  label,
  value,
  hint,
  help,
  icon: Icon,
  to,
  tone = "neutral",
  trend,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  /** Plain-English explanation behind the ⓘ. */
  help: ReactNode;
  icon: LucideIcon;
  to?: string;
  tone?: "neutral" | "critical" | "high" | "positive";
  /** Only pass this when the comparison is computed from stored history. */
  trend?: { label: string; direction: "up" | "down" | "flat" };
}) {
  const iconTone = {
    neutral: "bg-accent-soft text-accent",
    critical: "bg-critical-soft text-critical",
    high: "bg-high-soft text-high",
    positive: "bg-low-soft text-low",
  }[tone];

  const body = (
    <>
      <div className="flex items-center gap-1">
        <span className="text-[0.8125rem] font-medium leading-5 text-muted">{label}</span>
        <span className="relative z-[1] inline-flex"><InfoTooltip label={`About ${label}`}>{help}</InfoTooltip></span>
      </div>
      <div className="mt-2 flex items-center gap-3 sm:mt-2.5">
        <span className={cn("grid size-9 shrink-0 place-items-center rounded-[10px] sm:size-10", iconTone)}>
          <Icon className="size-5" strokeWidth={1.9} aria-hidden="true" />
        </span>
        <span className="num text-[2rem] font-bold leading-none tracking-[-0.045em] sm:text-[2.125rem]">{value}</span>
      </div>
      {hint ? <p className="mt-2.5 text-xs leading-[1.125rem] text-subtle">{hint}</p> : null}
      {trend ? (
        <p className="mt-2 text-xs text-muted">
          <span aria-hidden="true">{trend.direction === "up" ? "↑" : trend.direction === "down" ? "↓" : "→"}</span>{" "}
          {trend.label}
        </p>
      ) : null}
    </>
  );

  const className = "card relative flex min-w-0 flex-col p-3.5 sm:px-5 sm:py-4";
  return (
    <div className={cn(className, to && "metric-link")}>
      {body}
      {to ? (
        <Link to={to} aria-label={label} className="absolute inset-0 rounded-card focus-visible:outline-accent" />
      ) : null}
    </div>
  );
}
