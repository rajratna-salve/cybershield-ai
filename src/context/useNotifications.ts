import { createContext, useContext } from 'react';
import type { AlertSilencePayload } from '../types/api';
import type { NotificationState } from './notificationStore';

export interface NotificationContextValue extends NotificationState {
  refreshNotifications: () => Promise<void>;
  acknowledgeNotification: (alertId: string, note?: string) => Promise<boolean>;
  silenceNotification: (
    alertId: string,
    payload: AlertSilencePayload
  ) => Promise<boolean>;
  resolveNotification: (alertId: string) => Promise<boolean>;
  clearActionFeedback: () => void;
}

export const NotificationContext = createContext<
  NotificationContextValue | undefined
>(undefined);

export function useNotifications(): NotificationContextValue {
  const context = useContext(NotificationContext);
  if (!context) {
    throw new Error(
      'useNotifications must be used within a NotificationProvider'
    );
  }
  return context;
}
