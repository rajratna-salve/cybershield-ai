import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { api, mapUser, setAuthToken, getAuthToken, onUnauthorized, ApiClientError } from '../api/client';
import { normalizeUserRole, type AuthUser, type UserRole } from '../types';

interface AuthContextType {
  user: AuthUser | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  authError: string | null;
  role: UserRole;
  isAdmin: boolean;
  isAnalyst: boolean;
  isViewer: boolean;
  canManageUsers: boolean;
  canManageRules: boolean;
  canTriageIncidents: boolean;
  canViewAuditLogs: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  clearAuthError: () => void;
}


const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [token, setTokenState] = useState<string | null>(getAuthToken());
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [authError, setAuthError] = useState<string | null>(null);

  // Validate existing stored session with backend on initial load
  const verifySession = useCallback(async () => {
    const existingToken = getAuthToken();
    if (!existingToken) {
      setUser(null);
      setTokenState(null);
      setIsLoading(false);
      return;
    }

    try {
      const me = await api.getMe();
      setUser(mapUser(me));
      setTokenState(existingToken);
    } catch {
      // Token is invalid, expired, or revoked
      setAuthToken(null);
      setUser(null);
      setTokenState(null);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    verifySession();

    // Register 401 interceptor
    onUnauthorized(() => {
      setUser(null);
      setTokenState(null);
      setAuthError('Your session has expired. Please log in again.');
    });
  }, [verifySession]);

  const login = async (username: string, password: string) => {
    setIsLoading(true);
    setAuthError(null);
    try {
      const res = await api.login({ username, password });
      setUser(mapUser(res.user));
      setTokenState(res.access_token);
    } catch (err: unknown) {
      let msg = 'Failed to authenticate. Please check your credentials.';
      if (err instanceof ApiClientError) {
        msg = err.message;
      }
      setAuthError(msg);
      throw err;
    } finally {
      setIsLoading(false);
    }
  };

  const logout = async () => {
    setIsLoading(true);
    try {
      await api.logout().catch(() => {});
    } finally {
      setAuthToken(null);
      setUser(null);
      setTokenState(null);
      setIsLoading(false);
    }
  };

  const clearAuthError = () => {
    setAuthError(null);
  };

  const role: UserRole = normalizeUserRole(user?.role);
  const isAdmin = role === 'admin';
  const isAnalyst = role === 'security_analyst';
  const isViewer = role === 'viewer';

  const canManageUsers = isAdmin;
  const canManageRules = isAdmin;
  const canTriageIncidents = isAdmin || isAnalyst;
  const canViewAuditLogs = isAdmin || isAnalyst;

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!user,
        isLoading,
        authError,
        role,
        isAdmin,
        isAnalyst,
        isViewer,
        canManageUsers,
        canManageRules,
        canTriageIncidents,
        canViewAuditLogs,
        login,
        logout,
        clearAuthError,
      }}
    >

      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
