"use client";

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { apiClient, ApiClientError, type AuthSessionResponse } from "./api-client";

interface AuthContextValue {
  session: AuthSessionResponse | null;
  loading: boolean;
  refresh: () => Promise<AuthSessionResponse | null>;
  setSession: (next: AuthSessionResponse | null) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<AuthSessionResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async (): Promise<AuthSessionResponse | null> => {
    try {
      const data = await apiClient.getMe();
      setSession(data);
      return data;
    } catch (error) {
      if (error instanceof ApiClientError && error.status === 401) {
        setSession(null);
        return null;
      }
      setSession(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    apiClient
      .getMe()
      .then((data) => {
        if (!cancelled) {
          setSession(data);
        }
      })
      .catch((error) => {
        if (!cancelled) {
          if (error instanceof ApiClientError && error.status === 401) {
            setSession(null);
          } else {
            setSession(null);
          }
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiClient.logout();
    } finally {
      setSession(null);
    }
  }, []);

  return (
    <AuthContext.Provider value={{ session, loading, refresh, setSession, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used inside an AuthProvider.");
  }
  return context;
}
