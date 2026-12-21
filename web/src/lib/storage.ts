/**
 * Safe localStorage access.
 *
 * Storage can throw SecurityError/QuotaExceededError in private windows,
 * sandboxed frames, or when the user blocks site data. A failed read/write must
 * never crash a page; callers get null/false and can keep working in memory.
 */
export function readStorage(key: string): string | null {
  try {
    return globalThis.localStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export function writeStorage(key: string, value: string): boolean {
  try {
    if (!globalThis.localStorage) return false;
    globalThis.localStorage.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

export function removeStorage(key: string): void {
  try {
    globalThis.localStorage?.removeItem(key);
  } catch {
    /* storage unavailable */
  }
}
