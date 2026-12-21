export type Theme = "light" | "dark";

const STORAGE_KEY = "clanker-guard.theme";
const THEME_EVENT = "clanker-guard:theme-change";

/**
 * Light mode is the documented default. A stored preference always wins;
 * otherwise the OS preference is honoured.
 */
export function resolveInitialTheme(): Theme {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    /* storage unavailable */
  }
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches) {
    return "dark";
  }
  return "light";
}

export function currentTheme(): Theme {
  const attr = document.documentElement.dataset.theme;
  if (attr === "light" || attr === "dark") return attr;
  return resolveInitialTheme();
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.dataset.theme = theme;
  try {
    localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    /* ignore */
  }
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent<Theme>(THEME_EVENT, { detail: theme }));
  }
}

/**
 * Subscribe to theme changes from any control or another browser tab. Both the
 * header's circular toggle and the profile menu's mode item use this hook so
 * they always show the same state.
 */
export function subscribeTheme(listener: (theme: Theme) => void): () => void {
  const onLocal = (event: Event) => {
    const theme = (event as CustomEvent<Theme>).detail;
    if (theme === "light" || theme === "dark") listener(theme);
  };
  const onStorage = (event: StorageEvent) => {
    if (event.key !== STORAGE_KEY) return;
    if (event.newValue === "light" || event.newValue === "dark") {
      applyTheme(event.newValue);
      listener(event.newValue);
    }
  };
  window.addEventListener(THEME_EVENT, onLocal);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(THEME_EVENT, onLocal);
    window.removeEventListener("storage", onStorage);
  };
}
