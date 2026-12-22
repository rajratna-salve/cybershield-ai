import type {
  AlertAcknowledgePayload,
  AlertNotificationApiResponse,
  AlertSilencePayload,
  AlertSummaryApiResponse,
  PaginatedAlertsApiResponse,
} from '../types/api.ts';

export interface NotificationApiPort {
  listAlerts: (
    params?: {
      page?: number;
      page_size?: number;
      status?: string;
      channel?: string;
      severity?: string;
      search?: string;
    },
    signal?: AbortSignal
  ) => Promise<PaginatedAlertsApiResponse>;
  getAlertSummary: (signal?: AbortSignal) => Promise<AlertSummaryApiResponse>;
  acknowledgeAlert: (
    alertId: string,
    payload?: AlertAcknowledgePayload,
    signal?: AbortSignal
  ) => Promise<AlertNotificationApiResponse>;
  silenceAlert: (
    alertId: string,
    payload: AlertSilencePayload,
    signal?: AbortSignal
  ) => Promise<AlertNotificationApiResponse>;
  resolveAlert: (
    alertId: string,
    signal?: AbortSignal
  ) => Promise<AlertNotificationApiResponse>;
}

export interface NotificationState {
  alerts: AlertNotificationApiResponse[];
  summary: AlertSummaryApiResponse | null;
  unreadCount: number;
  hasLoaded: boolean;
  isLoading: boolean;
  isRefreshing: boolean;
  busyAlertId: string | null;
  error: string | null;
  actionError: string | null;
  actionSuccess: string | null;
}

export function createInitialNotificationState(): NotificationState {
  return {
    alerts: [],
    summary: null,
    unreadCount: 0,
    hasLoaded: false,
    isLoading: false,
    isRefreshing: false,
    busyAlertId: null,
    error: null,
    actionError: null,
    actionSuccess: null,
  };
}

export function computeUnreadCount(
  summary: AlertSummaryApiResponse | null,
  alerts: AlertNotificationApiResponse[]
): number {
  if (summary) {
    return Math.max(0, summary.active_alerts);
  }
  return alerts.filter(
    (alert) => alert.status === 'dispatched' || alert.status === 'pending'
  ).length;
}

function formatApiError(err: unknown, fallback: string): string {
  const status =
    typeof err === 'object' && err !== null && 'status' in err
      ? Number((err as { status?: unknown }).status)
      : undefined;
  const message =
    err instanceof Error && err.message ? err.message : fallback;

  if (status === 401) {
    return `Authentication required (401): ${message}`;
  }
  if (status === 403) {
    return `Permission denied (403): ${message}`;
  }
  return message;
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'AbortError'
  );
}

export interface NotificationController {
  load: (options?: { force?: boolean; signal?: AbortSignal }) => Promise<void>;
  acknowledge: (alertId: string, note?: string) => Promise<boolean>;
  silence: (alertId: string, payload: AlertSilencePayload) => Promise<boolean>;
  resolve: (alertId: string) => Promise<boolean>;
  clearActionFeedback: () => void;
}

export function createNotificationController(deps: {
  api: NotificationApiPort;
  getState: () => NotificationState;
  setState: (updater: (prev: NotificationState) => NotificationState) => void;
}): NotificationController {
  let inFlightLoad: Promise<void> | null = null;

  const load: NotificationController['load'] = async (options) => {
    const force = options?.force ?? false;
    const current = deps.getState();

    if (inFlightLoad) {
      return inFlightLoad;
    }
    if (current.hasLoaded && !force && !current.error) {
      return;
    }

    deps.setState((prev) => ({
      ...prev,
      isLoading: !prev.hasLoaded,
      isRefreshing: prev.hasLoaded,
      error: null,
    }));

    const run = (async () => {
      try {
        const [alertsRes, summaryRes] = await Promise.all([
          deps.api.listAlerts({ page: 1, page_size: 25 }, options?.signal),
          deps.api.getAlertSummary(options?.signal),
        ]);

        deps.setState((prev) => ({
          ...prev,
          alerts: alertsRes.items,
          summary: summaryRes,
          unreadCount: computeUnreadCount(summaryRes, alertsRes.items),
          hasLoaded: true,
          isLoading: false,
          isRefreshing: false,
          error: null,
        }));
      } catch (err: unknown) {
        if (isAbortError(err)) {
          deps.setState((prev) => ({
            ...prev,
            isLoading: false,
            isRefreshing: false,
          }));
          return;
        }
        const message = formatApiError(
          err,
          'Failed to load notifications from backend.'
        );
        deps.setState((prev) => ({
          ...prev,
          isLoading: false,
          isRefreshing: false,
          error: message,
        }));
      } finally {
        inFlightLoad = null;
      }
    })();

    inFlightLoad = run;
    return run;
  };

  const acknowledge: NotificationController['acknowledge'] = async (
    alertId,
    note
  ) => {
    deps.setState((prev) => ({
      ...prev,
      busyAlertId: alertId,
      actionError: null,
      actionSuccess: null,
    }));

    try {
      const updated = await deps.api.acknowledgeAlert(
        alertId,
        note ? { note } : {}
      );
      deps.setState((prev) => ({
        ...prev,
        alerts: prev.alerts.map((a) => (a.id === alertId ? updated : a)),
      }));
      await load({ force: true });
      deps.setState((prev) => ({
        ...prev,
        busyAlertId: null,
        actionSuccess: `Alert ${alertId} acknowledged.`,
      }));
      return true;
    } catch (err: unknown) {
      deps.setState((prev) => ({
        ...prev,
        busyAlertId: null,
        actionError: formatApiError(err, 'Failed to acknowledge alert.'),
      }));
      return false;
    }
  };

  const silence: NotificationController['silence'] = async (
    alertId,
    payload
  ) => {
    deps.setState((prev) => ({
      ...prev,
      busyAlertId: alertId,
      actionError: null,
      actionSuccess: null,
    }));

    try {
      const updated = await deps.api.silenceAlert(alertId, payload);
      deps.setState((prev) => ({
        ...prev,
        alerts: prev.alerts.map((a) => (a.id === alertId ? updated : a)),
      }));
      await load({ force: true });
      deps.setState((prev) => ({
        ...prev,
        busyAlertId: null,
        actionSuccess: `Alert ${alertId} muted for ${payload.silence_duration_minutes} minutes.`,
      }));
      return true;
    } catch (err: unknown) {
      deps.setState((prev) => ({
        ...prev,
        busyAlertId: null,
        actionError: formatApiError(err, 'Failed to silence alert.'),
      }));
      return false;
    }
  };

  const resolve: NotificationController['resolve'] = async (alertId) => {
    deps.setState((prev) => ({
      ...prev,
      busyAlertId: alertId,
      actionError: null,
      actionSuccess: null,
    }));

    try {
      const updated = await deps.api.resolveAlert(alertId);
      deps.setState((prev) => ({
        ...prev,
        alerts: prev.alerts.map((a) => (a.id === alertId ? updated : a)),
      }));
      await load({ force: true });
      deps.setState((prev) => ({
        ...prev,
        busyAlertId: null,
        actionSuccess: `Alert ${alertId} marked as resolved.`,
      }));
      return true;
    } catch (err: unknown) {
      deps.setState((prev) => ({
        ...prev,
        busyAlertId: null,
        actionError: formatApiError(err, 'Failed to resolve alert.'),
      }));
      return false;
    }
  };

  const clearActionFeedback = () => {
    deps.setState((prev) => ({
      ...prev,
      actionError: null,
      actionSuccess: null,
    }));
  };

  return {
    load,
    acknowledge,
    silence,
    resolve,
    clearActionFeedback,
  };
}

export interface SubscribableNotificationStore extends NotificationController {
  getSnapshot: () => NotificationState;
  subscribe: (listener: () => void) => () => void;
}

export function createNotificationStore(
  apiPort: NotificationApiPort
): SubscribableNotificationStore {
  let state = createInitialNotificationState();
  const listeners = new Set<() => void>();

  const controller = createNotificationController({
    api: apiPort,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
      for (const listener of listeners) {
        listener();
      }
    },
  });

  return {
    ...controller,
    getSnapshot: () => state,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
