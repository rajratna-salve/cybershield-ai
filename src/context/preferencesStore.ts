import type {
  UserPreferencesApiResponse,
  UserPreferencesUpdatePayload,
} from '../types/api.ts';

export interface PreferencesApiPort {
  getUserPreferences: (signal?: AbortSignal) => Promise<UserPreferencesApiResponse>;
  updateUserPreferences: (
    payload: UserPreferencesUpdatePayload,
    signal?: AbortSignal
  ) => Promise<UserPreferencesApiResponse>;
}

export interface PreferencesState {
  preferences: UserPreferencesApiResponse | null;
  isLoading: boolean;
  hasLoaded: boolean;
  loadError: string | null;
  isSaving: boolean;
  saveError: string | null;
  saveSuccess: boolean;
}

export const DEFAULT_USER_PREFERENCES: Omit<
  UserPreferencesApiResponse,
  'id' | 'user_id' | 'updated_at'
> = {
  default_landing_page: 'overview',
  events_page_size: 25,
  timezone: 'UTC',
  default_report_format: 'json',
  alert_min_severity: 'low',
  compact_tables: false,
  auto_refresh_events: true,
};

export function createInitialPreferencesState(): PreferencesState {
  return {
    preferences: null,
    isLoading: false,
    hasLoaded: false,
    loadError: null,
    isSaving: false,
    saveError: null,
    saveSuccess: false,
  };
}

export interface PreferencesController {
  load: (options?: { signal?: AbortSignal }) => Promise<UserPreferencesApiResponse | null>;
  save: (
    payload: UserPreferencesUpdatePayload,
    options?: { signal?: AbortSignal }
  ) => Promise<boolean>;
  clearFeedback: () => void;
  reset: () => void;
}

export function createPreferencesController({
  apiPort,
  getState,
  setState,
}: {
  apiPort: PreferencesApiPort;
  getState: () => PreferencesState;
  setState: (updater: (prev: PreferencesState) => PreferencesState) => void;
}): PreferencesController {
  return {
    async load(options) {
      setState((prev) => ({
        ...prev,
        isLoading: !prev.hasLoaded,
        loadError: null,
      }));

      try {
        const res = await apiPort.getUserPreferences(options?.signal);
        if (options?.signal?.aborted) return null;
        setState((prev) => ({
          ...prev,
          preferences: res,
          isLoading: false,
          hasLoaded: true,
          loadError: null,
        }));
        return res;
      } catch (err: unknown) {
        if (
          (err instanceof DOMException && err.name === 'AbortError') ||
          (err instanceof Error && err.name === 'AbortError') ||
          options?.signal?.aborted
        ) {
          return null;
        }
        const message =
          err instanceof Error && err.message
            ? err.message
            : 'Failed to load user workspace preferences.';
        setState((prev) => ({
          ...prev,
          isLoading: false,
          hasLoaded: true,
          loadError: message,
        }));
        return null;
      }
    },

    async save(payload, options) {
      setState((prev) => ({
        ...prev,
        isSaving: true,
        saveError: null,
        saveSuccess: false,
      }));

      try {
        const updated = await apiPort.updateUserPreferences(payload, options?.signal);
        if (options?.signal?.aborted) return false;
        setState((prev) => ({
          ...prev,
          preferences: updated,
          hasLoaded: true,
          loadError: null,
          isSaving: false,
          saveError: null,
          saveSuccess: true,
        }));
        return true;
      } catch (err: unknown) {
        if (
          (err instanceof DOMException && err.name === 'AbortError') ||
          (err instanceof Error && err.name === 'AbortError') ||
          options?.signal?.aborted
        ) {
          setState((prev) => ({
            ...prev,
            isSaving: false,
            saveSuccess: false,
          }));
          return false;
        }
        const message =
          err instanceof Error && err.message
            ? err.message
            : 'Failed to save workspace preferences.';
        setState((prev) => ({
          ...prev,
          isSaving: false,
          saveError: message,
          saveSuccess: false,
        }));
        return false;
      }
    },

    clearFeedback() {
      if (!getState().saveError && !getState().saveSuccess) return;
      setState((prev) => ({
        ...prev,
        saveError: null,
        saveSuccess: false,
      }));
    },

    reset() {
      setState(() => createInitialPreferencesState());
    },
  };
}

export interface PreferencesStore extends PreferencesController {
  getSnapshot: () => PreferencesState;
  subscribe: (listener: () => void) => () => void;
}

export function createPreferencesStore(
  apiPort: PreferencesApiPort
): PreferencesStore {
  let state = createInitialPreferencesState();
  const listeners = new Set<() => void>();

  const setState = (updater: (prev: PreferencesState) => PreferencesState) => {
    state = updater(state);
    listeners.forEach((listener) => listener());
  };

  const controller = createPreferencesController({
    apiPort,
    getState: () => state,
    setState,
  });

  return {
    ...controller,
    getSnapshot: () => state,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
