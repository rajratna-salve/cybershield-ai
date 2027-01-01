import React, { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import {
  THEME_PREFERENCE_OPTIONS,
  createThemeStore,
  type ThemeStorePorts,
} from './themeStore';
import { ThemeContext, type ThemeContextValue } from './useTheme';

export const ThemeProvider: React.FC<{
  children: React.ReactNode;
  ports?: ThemeStorePorts;
}> = ({ children, ports }) => {
  const [store] = useState(() => createThemeStore(ports));
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot);

  useEffect(() => {
    return store.attachSystemListener();
  }, [store]);

  const value: ThemeContextValue = useMemo(
    () => ({
      preference: state.preference,
      resolvedTheme: state.resolvedTheme,
      options: THEME_PREFERENCE_OPTIONS,
      setPreference: store.setPreference,
    }),
    [state.preference, state.resolvedTheme, store]
  );

  return (
    <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
  );
};
