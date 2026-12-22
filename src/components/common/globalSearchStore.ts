import type {
  GlobalSearchApiResponse,
  GlobalSearchItemApiResponse,
} from '../../types/api.ts';

export interface GlobalSearchApiPort {
  globalSearch: (
    query: string,
    limit?: number,
    signal?: AbortSignal
  ) => Promise<GlobalSearchApiResponse>;
}

export interface GlobalSearchState {
  isOpen: boolean;
  query: string;
  results: GlobalSearchApiResponse | null;
  isLoading: boolean;
  error: string | null;
  isUnauthorized: boolean;
  selectedIndex: number;
}

export const MIN_SEARCH_QUERY_LENGTH = 2;

export function createInitialGlobalSearchState(): GlobalSearchState {
  return {
    isOpen: false,
    query: '',
    results: null,
    isLoading: false,
    error: null,
    isUnauthorized: false,
    selectedIndex: -1,
  };
}

export function getFlattenedSearchItems(
  results: GlobalSearchApiResponse | null
): GlobalSearchItemApiResponse[] {
  if (!results) return [];
  return [
    ...(results.incidents || []),
    ...(results.events || []),
    ...(results.alerts || []),
    ...(results.detection_rules || []),
  ];
}

export function isGlobalSearchShortcut(e: {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
}): boolean {
  if (e.altKey || e.shiftKey) return false;
  return Boolean((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k');
}

export function getSearchShortcutLabel(): string {
  if (typeof navigator !== 'undefined') {
    const platform = `${navigator.platform || ''} ${navigator.userAgent || ''}`.toLowerCase();
    if (platform.includes('mac')) {
      return '⌘K';
    }
  }
  return 'Ctrl+K';
}

export interface GlobalSearchController {
  open: () => void;
  close: () => void;
  toggle: () => void;
  setQuery: (nextQuery: string) => void;
  executeSearch: (rawQuery: string) => Promise<void>;
  retry: () => Promise<void>;
  moveSelection: (delta: number) => void;
  setSelectedIndex: (index: number) => void;
  getSelectedItem: () => GlobalSearchItemApiResponse | null;
  dispose: () => void;
}

function getErrorStatus(err: unknown): number {
  if (err && typeof err === 'object' && 'status' in err) {
    const val = (err as { status?: unknown }).status;
    if (typeof val === 'number') return val;
  }
  return 0;
}

export function createGlobalSearchController({
  apiPort,
  getState,
  setState,
  debounceMs = 250,
  limit = 5,
}: {
  apiPort: GlobalSearchApiPort;
  getState: () => GlobalSearchState;
  setState: (updater: (prev: GlobalSearchState) => GlobalSearchState) => void;
  debounceMs?: number;
  limit?: number;
}): GlobalSearchController {
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let activeController: AbortController | null = null;
  let latestRequestSeq = 0;

  const cancelPending = () => {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  };

  const executeSearch = async (rawQuery: string) => {
    const trimmed = rawQuery.trim();
    if (trimmed.length < MIN_SEARCH_QUERY_LENGTH) {
      cancelPending();
      latestRequestSeq += 1;
      setState((prev) => ({
        ...prev,
        results: null,
        isLoading: false,
        error: null,
        isUnauthorized: false,
        selectedIndex: -1,
      }));
      return;
    }

    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;
    latestRequestSeq += 1;
    const requestSeq = latestRequestSeq;

    setState((prev) => ({
      ...prev,
      isLoading: true,
      error: null,
      isUnauthorized: false,
    }));

    try {
      const response = await apiPort.globalSearch(trimmed, limit, controller.signal);
      if (requestSeq !== latestRequestSeq || controller.signal.aborted) {
        return;
      }

      const flattened = getFlattenedSearchItems(response);
      setState((prev) => ({
        ...prev,
        results: response,
        isLoading: false,
        error: null,
        isUnauthorized: false,
        selectedIndex: flattened.length > 0 ? 0 : -1,
      }));
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      if (err instanceof Error && err.name === 'AbortError') {
        return;
      }
      if (requestSeq !== latestRequestSeq || controller.signal.aborted) {
        return;
      }

      const status = getErrorStatus(err);
      const isUnauthorized = status === 401 || status === 403;
      const message =
        err instanceof Error && err.message
          ? err.message
          : 'Failed to query global search endpoint.';

      setState((prev) => ({
        ...prev,
        results: null,
        isLoading: false,
        error: isUnauthorized
          ? status === 401
            ? 'Your session is unauthorized or expired. Please sign in again to search.'
            : message
          : message,
        isUnauthorized,
        selectedIndex: -1,
      }));
    }
  };

  return {
    open() {
      setState((prev) => ({
        ...prev,
        isOpen: true,
      }));
    },
    close() {
      cancelPending();
      latestRequestSeq += 1;
      setState((prev) => ({
        ...prev,
        isOpen: false,
        isLoading: false,
      }));
    },
    toggle() {
      if (getState().isOpen) {
        this.close();
      } else {
        this.open();
      }
    },
    setQuery(nextQuery: string) {
      setState((prev) => ({
        ...prev,
        query: nextQuery,
        error: null,
        isUnauthorized: false,
      }));

      if (debounceTimer !== null) {
        clearTimeout(debounceTimer);
        debounceTimer = null;
      }

      const trimmed = nextQuery.trim();
      if (trimmed.length < MIN_SEARCH_QUERY_LENGTH) {
        if (activeController) {
          activeController.abort();
          activeController = null;
        }
        latestRequestSeq += 1;
        setState((prev) => ({
          ...prev,
          results: null,
          isLoading: false,
          error: null,
          isUnauthorized: false,
          selectedIndex: -1,
        }));
        return;
      }

      setState((prev) => ({
        ...prev,
        isLoading: true,
      }));

      if (debounceMs <= 0) {
        void executeSearch(nextQuery);
      } else {
        debounceTimer = setTimeout(() => {
          debounceTimer = null;
          void executeSearch(nextQuery);
        }, debounceMs);
      }
    },
    async retry() {
      await executeSearch(getState().query);
    },
    executeSearch,
    moveSelection(delta: number) {
      setState((prev) => {
        const items = getFlattenedSearchItems(prev.results);
        if (items.length === 0) {
          return { ...prev, selectedIndex: -1 };
        }
        const current = prev.selectedIndex < 0 ? 0 : prev.selectedIndex;
        const next = (current + delta + items.length) % items.length;
        return { ...prev, selectedIndex: next };
      });
    },
    setSelectedIndex(index: number) {
      setState((prev) => ({
        ...prev,
        selectedIndex: index,
      }));
    },
    getSelectedItem() {
      const state = getState();
      const items = getFlattenedSearchItems(state.results);
      if (state.selectedIndex < 0 || state.selectedIndex >= items.length) {
        return null;
      }
      return items[state.selectedIndex];
    },
    dispose() {
      cancelPending();
      latestRequestSeq += 1;
    },
  };
}
