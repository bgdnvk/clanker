import type { ReactNode } from "react";
import { InfoTooltip } from "./ui/InfoTooltip";

export function PageHeader({
  title,
  description,
  help,
  actions,
}: {
  title: string;
  description?: ReactNode;
  /** Plain-English help behind the ⓘ beside the title. Never a substitute for a required warning. */
  help?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-center justify-between gap-x-5 gap-y-3 sm:mb-6">
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <h1 className="text-2xl font-bold tracking-[-0.035em] sm:text-[1.75rem] sm:leading-9">{title}</h1>
          {help ? <InfoTooltip label={`About ${title}`}>{help}</InfoTooltip> : null}
        </div>
        {description ? <p className="mt-1.5 max-w-3xl text-[0.84375rem] leading-5 text-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
