import React, {
  useCallback,
  useEffect,
  useMemo,
  useState,
  useSyncExternalStore,
} from 'react';
import { api } from '../api/client';
import { createNotificationStore } from './notificationStore';
import {
  NotificationContext,
  type NotificationContextValue,
} from './useNotifications';

export const NotificationProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [store] = useState(() => createNotificationStore(api));
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot);

  useEffect(() => {
    const abortController = new AbortController();
    void store.load({ signal: abortController.signal });
    return () => {
      abortController.abort();
    };
  }, [store]);

  const refreshNotifications = useCallback(
    () => store.load({ force: true }),
    [store]
  );

  const value: NotificationContextValue = useMemo(
    () => ({
      ...state,
      refreshNotifications,
      acknowledgeNotification: store.acknowledge,
      silenceNotification: store.silence,
      resolveNotification: store.resolve,
      clearActionFeedback: store.clearActionFeedback,
    }),
    [state, refreshNotifications, store]
  );

  return (
    <NotificationContext.Provider value={value}>
      {children}
    </NotificationContext.Provider>
  );
};
