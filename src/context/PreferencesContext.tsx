import React, { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { api } from '../api/client';
import { createPreferencesStore, type PreferencesApiPort } from './preferencesStore';
import { PreferencesContext, type PreferencesContextValue } from './usePreferences';

export const PreferencesProvider: React.FC<{
  children: React.ReactNode;
  apiPort?: PreferencesApiPort;
}> = ({ children, apiPort }) => {
  const [store] = useState(() => createPreferencesStore(apiPort || api));
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot);

  useEffect(() => {
    const abortController = new AbortController();
    void store.load({ signal: abortController.signal });
    return () => {
      abortController.abort();
    };
  }, [store]);

  const reloadPreferences = useCallback(async () => {
    await store.load();
  }, [store]);

  const value: PreferencesContextValue = useMemo(
    () => ({
      ...state,
      reloadPreferences,
      savePreferences: store.save,
      clearSaveFeedback: store.clearFeedback,
    }),
    [state, reloadPreferences, store]
  );

  return (
    <PreferencesContext.Provider value={value}>
      {children}
    </PreferencesContext.Provider>
  );
};
