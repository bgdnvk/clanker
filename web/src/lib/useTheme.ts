import { useCallback, useEffect, useState } from "react";
import { applyTheme, resolveInitialTheme, subscribeTheme, type Theme } from "./theme";

/**
 * Shared theme state for the header, profile menu and account page. The
 * preference lives in localStorage (persisted across sessions) and every
 * control subscribes to the same change event.
 */
export function useTheme(): { theme: Theme; setTheme: (theme: Theme) => void; toggleTheme: () => void } {
  const [theme, setThemeState] = useState<Theme>(() => resolveInitialTheme());

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => subscribeTheme((next) => setThemeState(next)), []);

  const setTheme = useCallback((next: Theme) => {
    applyTheme(next);
    setThemeState(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme(theme === "dark" ? "light" : "dark");
  }, [theme, setTheme]);

  return { theme, setTheme, toggleTheme };
}
