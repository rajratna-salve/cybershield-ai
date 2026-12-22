import { createContext, useContext } from 'react';
import type { UserPreferencesUpdatePayload } from '../types/api';
import type { PreferencesState } from './preferencesStore';

export interface PreferencesContextValue extends PreferencesState {
  reloadPreferences: () => Promise<void>;
  savePreferences: (payload: UserPreferencesUpdatePayload) => Promise<boolean>;
  clearSaveFeedback: () => void;
}

export const PreferencesContext = createContext<
  PreferencesContextValue | undefined
>(undefined);

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) {
    throw new Error('usePreferences must be used within a PreferencesProvider');
  }
  return ctx;
}
