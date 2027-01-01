/**
 * CyberShield AI — Centralized Theme Store (Phase 1 Design Foundation)
 *
 * Pure, framework-agnostic state manager for Light, Dark, and System theme modes.
 * Persists user preference under `cybershield_theme` and applies the resolved theme
 * to the document root via `data-theme`.
 */

export type ThemePreference = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'cybershield_theme';
export const THEME_PREFERENCE_OPTIONS: readonly ThemePreference[] = [
  'light',
  'dark',
  'system',
] as const;

export interface ThemeState {
  preference: ThemePreference;
  resolvedTheme: ResolvedTheme;
}

export interface ThemeStoragePort {
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
}

export interface MediaQueryListLike {
  matches: boolean;
  addEventListener?: (type: 'change', listener: () => void) => void;
  removeEventListener?: (type: 'change', listener: () => void) => void;
  addListener?: (listener: () => void) => void;
  removeListener?: (listener: () => void) => void;
}

export interface ThemeRootPort {
  setAttribute: (name: string, value: string) => void;
  style?: { colorScheme?: string };
}

export interface ThemeStorePorts {
  storage?: ThemeStoragePort | null;
  matchMedia?: ((query: string) => MediaQueryListLike) | null;
  root?: ThemeRootPort | null;
}

export interface ThemeStore {
  getSnapshot: () => ThemeState;
  setPreference: (preference: ThemePreference) => void;
  subscribe: (listener: () => void) => () => void;
  attachSystemListener: () => () => void;
}

/** Validate raw value from storage and fall back to 'system' when invalid. */
export function normalizeThemePreference(raw: unknown): ThemePreference {
  if (raw === 'light' || raw === 'dark' || raw === 'system') {
    return raw;
  }
  return 'system';
}

/** Read saved theme preference safely when localStorage may be unavailable. */
export function readStoredThemePreference(
  storage?: ThemeStoragePort | null
): ThemePreference {
  if (!storage) return 'system';
  try {
    return normalizeThemePreference(storage.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'system';
  }
}

/** Persist theme preference safely without throwing on storage restrictions. */
export function writeStoredThemePreference(
  preference: ThemePreference,
  storage?: ThemeStoragePort | null
): void {
  if (!storage) return;
  try {
    storage.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // Ignore storage quota or private-browsing errors
  }
}

/** Determine whether the OS prefers dark mode using a safe fallback. */
export function getSystemPrefersDark(
  matchMediaFn?: ((query: string) => MediaQueryListLike) | null
): boolean {
  if (!matchMediaFn) return false;
  try {
    return Boolean(matchMediaFn('(prefers-color-scheme: dark)').matches);
  } catch {
    return false;
  }
}

/** Resolve a preference ('light' | 'dark' | 'system') to an active theme. */
export function resolveTheme(
  preference: ThemePreference,
  systemPrefersDark: boolean
): ResolvedTheme {
  if (preference === 'dark') return 'dark';
  if (preference === 'light') return 'light';
  return systemPrefersDark ? 'dark' : 'light';
}

/** Apply resolved theme to document root (`data-theme` and native `color-scheme`). */
export function applyThemeToRoot(
  resolvedTheme: ResolvedTheme,
  root?: ThemeRootPort | null
): void {
  if (!root) return;
  try {
    root.setAttribute('data-theme', resolvedTheme);
    if (root.style) {
      root.style.colorScheme = resolvedTheme;
    }
  } catch {
    // Ignore non-DOM environments
  }
}

function getDefaultStorage(): ThemeStoragePort | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage;
    }
  } catch {
    // Ignore restricted storage access
  }
  return null;
}

function getDefaultMatchMedia(): ((query: string) => MediaQueryListLike) | null {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia.bind(window);
  }
  return null;
}

function getDefaultRoot(): ThemeRootPort | null {
  if (typeof document !== 'undefined' && document.documentElement) {
    return document.documentElement;
  }
  return null;
}

/**
 * Create a centralized theme store instance.
 * Accepts optional injected ports for deterministic unit testing in Node.
 */
export function createThemeStore(ports: ThemeStorePorts = {}): ThemeStore {
  const storage = ports.storage === undefined ? getDefaultStorage() : ports.storage;
  const matchMediaFn =
    ports.matchMedia === undefined ? getDefaultMatchMedia() : ports.matchMedia;
  const root = ports.root === undefined ? getDefaultRoot() : ports.root;

  const initialPreference = readStoredThemePreference(storage);
  const initialResolved = resolveTheme(
    initialPreference,
    getSystemPrefersDark(matchMediaFn)
  );

  let state: ThemeState = {
    preference: initialPreference,
    resolvedTheme: initialResolved,
  };

  applyThemeToRoot(state.resolvedTheme, root);

  const listeners = new Set<() => void>();

  const emit = () => {
    for (const listener of listeners) {
      listener();
    }
  };

  const setPreference = (nextRaw: ThemePreference) => {
    const preference = normalizeThemePreference(nextRaw);
    const resolvedTheme = resolveTheme(
      preference,
      getSystemPrefersDark(matchMediaFn)
    );

    writeStoredThemePreference(preference, storage);
    applyThemeToRoot(resolvedTheme, root);

    if (
      state.preference === preference &&
      state.resolvedTheme === resolvedTheme
    ) {
      return;
    }

    state = { preference, resolvedTheme };
    emit();
  };

  const attachSystemListener = () => {
    if (!matchMediaFn) return () => {};

    let mediaQuery: MediaQueryListLike;
    try {
      mediaQuery = matchMediaFn('(prefers-color-scheme: dark)');
    } catch {
      return () => {};
    }

    const handleSystemChange = () => {
      if (state.preference !== 'system') return;
      const resolvedTheme = resolveTheme('system', Boolean(mediaQuery.matches));
      if (state.resolvedTheme === resolvedTheme) return;
      applyThemeToRoot(resolvedTheme, root);
      state = { preference: 'system', resolvedTheme };
      emit();
    };

    if (typeof mediaQuery.addEventListener === 'function') {
      mediaQuery.addEventListener('change', handleSystemChange);
      return () => {
        mediaQuery.removeEventListener?.('change', handleSystemChange);
      };
    }

    if (typeof mediaQuery.addListener === 'function') {
      mediaQuery.addListener(handleSystemChange);
      return () => {
        mediaQuery.removeListener?.(handleSystemChange);
      };
    }

    return () => {};
  };

  return {
    getSnapshot: () => state,
    setPreference,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    attachSystemListener,
  };
}
