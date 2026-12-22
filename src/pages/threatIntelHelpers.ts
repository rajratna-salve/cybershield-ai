import type { IntelligenceIOC } from '../types/index.ts';
import type {
  ThreatIndicatorApiResponse,
  ThreatIndicatorUpdatePayload,
} from '../types/api.ts';

export interface ThreatIntelApiPort {
  updateThreatIndicatorStatus: (
    indicatorId: string,
    payload: ThreatIndicatorUpdatePayload
  ) => Promise<ThreatIndicatorApiResponse>;
}

export interface ThreatIntelState {
  iocs: IntelligenceIOC[];
  blockingIds: string[];
  actionError: string | null;
  actionSuccess: string | null;
}

export function createInitialThreatIntelState(
  initialIocs: IntelligenceIOC[] = []
): ThreatIntelState {
  return {
    iocs: initialIocs,
    blockingIds: [],
    actionError: null,
    actionSuccess: null,
  };
}

function getErrorStatus(err: unknown): number {
  if (err && typeof err === 'object' && 'status' in err) {
    const status = Number((err as { status?: unknown }).status);
    if (!Number.isNaN(status)) {
      return status;
    }
  }
  return 0;
}

function isAbortLikeError(err: unknown): boolean {
  if (err && typeof err === 'object' && 'name' in err) {
    const name = String((err as { name?: unknown }).name);
    if (name === 'AbortError' || name === 'TimeoutError') {
      return true;
    }
  }
  return false;
}

export function formatThreatIntelBlockError(
  err: unknown,
  indicatorLabel?: string
): string {
  const status = getErrorStatus(err);
  const rawMessage =
    err instanceof Error && err.message ? err.message.trim() : '';
  const targetPrefix = indicatorLabel ? `for "${indicatorLabel}" ` : '';

  if (status === 403) {
    return rawMessage
      ? `Permission denied (403) ${targetPrefix}: ${rawMessage}`
      : `Permission denied (403): Security Analyst or Admin privileges are required to block threat indicators.`;
  }

  if (status === 401) {
    return rawMessage
      ? `Authentication required (401) ${targetPrefix}: ${rawMessage}`
      : `Authentication required (401): Your session is missing or expired. Please sign in again.`;
  }

  if (isAbortLikeError(err) || status === 0) {
    const detail = rawMessage ? ` (${rawMessage})` : '';
    return `Connection failed while blocking indicator ${targetPrefix}— please check backend connectivity or timeout and retry${detail}.`;
  }

  return rawMessage
    ? `Failed to block indicator ${targetPrefix}(HTTP ${status}): ${rawMessage}`
    : `Failed to block indicator ${targetPrefix}(HTTP ${status}).`;
}

export interface ThreatIntelController {
  setIocs: (nextIocs: IntelligenceIOC[]) => void;
  blockIOC: (id: string) => Promise<boolean>;
  clearFeedback: () => void;
}

export function createThreatIntelController({
  apiPort,
  mapIndicator,
  getState,
  setState,
}: {
  apiPort: ThreatIntelApiPort;
  mapIndicator: (item: ThreatIndicatorApiResponse) => IntelligenceIOC;
  getState: () => ThreatIntelState;
  setState: (updater: (prev: ThreatIntelState) => ThreatIntelState) => void;
}): ThreatIntelController {
  const inFlightIds = new Set<string>();

  return {
    setIocs(nextIocs: IntelligenceIOC[]) {
      setState((prev) => ({
        ...prev,
        iocs: nextIocs,
      }));
    },

    async blockIOC(id: string): Promise<boolean> {
      if (inFlightIds.has(id) || getState().blockingIds.includes(id)) {
        return false;
      }

      const targetIoc = getState().iocs.find((item) => item.id === id);
      const indicatorLabel = targetIoc?.indicator;

      inFlightIds.add(id);
      setState((prev) => ({
        ...prev,
        blockingIds: prev.blockingIds.includes(id)
          ? prev.blockingIds
          : [...prev.blockingIds, id],
        actionError: null,
        actionSuccess: null,
      }));

      try {
        const updatedApi = await apiPort.updateThreatIndicatorStatus(id, {
          status: 'blocked',
        });
        const mapped = mapIndicator(updatedApi);

        setState((prev) => ({
          ...prev,
          iocs: prev.iocs.map((item) => (item.id === id ? mapped : item)),
          blockingIds: prev.blockingIds.filter((activeId) => activeId !== id),
          actionError: null,
          actionSuccess: `Indicator "${mapped.indicator}" is now blocked and recorded in the audit log.`,
        }));
        return true;
      } catch (err: unknown) {
        // Preserve original server status on failure so retry remains possible
        setState((prev) => ({
          ...prev,
          blockingIds: prev.blockingIds.filter((activeId) => activeId !== id),
          actionError: formatThreatIntelBlockError(err, indicatorLabel),
          actionSuccess: null,
        }));
        return false;
      } finally {
        inFlightIds.delete(id);
      }
    },

    clearFeedback() {
      setState((prev) => ({
        ...prev,
        actionError: null,
        actionSuccess: null,
      }));
    },
  };
}

export interface ThreatIntelStore extends ThreatIntelController {
  getSnapshot: () => ThreatIntelState;
  subscribe: (listener: () => void) => () => void;
}

export function createThreatIntelStore({
  apiPort,
  mapIndicator,
  initialIocs = [],
}: {
  apiPort: ThreatIntelApiPort;
  mapIndicator: (item: ThreatIndicatorApiResponse) => IntelligenceIOC;
  initialIocs?: IntelligenceIOC[];
}): ThreatIntelStore {
  let state = createInitialThreatIntelState(initialIocs);
  const listeners = new Set<() => void>();

  const setState = (updater: (prev: ThreatIntelState) => ThreatIntelState) => {
    state = updater(state);
    for (const listener of listeners) {
      listener();
    }
  };

  const controller = createThreatIntelController({
    apiPort,
    mapIndicator,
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
