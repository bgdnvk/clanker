import { useCallback } from "react";
import { navigate, useLocation } from "./router";

/**
 * URL query state with reload/popstate support. Components derive their filter
 * or tab values from the returned params and write changes through update;
 * empty values are omitted so links stay clean and reloads reconstruct the
 * exact view.
 */
export function useUrlState(): readonly [
  URLSearchParams,
  (changes: Record<string, string | null | undefined>, options?: { replace?: boolean }) => void,
] {
  const location = useLocation();
  const qIndex = location.indexOf("?");
  const search = qIndex >= 0 ? location.slice(qIndex + 1) : "";
  const pathname = qIndex >= 0 ? location.slice(0, qIndex) : location;
  const params = new URLSearchParams(search);
  const update = useCallback(
    (changes: Record<string, string | null | undefined>, options: { replace?: boolean } = {}) => {
      const next = new URLSearchParams(search);
      for (const [key, value] of Object.entries(changes)) {
        if (value === null || value === undefined || value === "") next.delete(key);
        else next.set(key, value);
      }
      const qs = next.toString();
      navigate(`${pathname}${qs ? `?${qs}` : ""}`, { replace: options.replace ?? true });
    },
    [pathname, search],
  );
  return [params, update] as const;
}
