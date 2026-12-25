import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import { api, getStoredToken, setStoredToken } from '../services/api';
import type { User } from '../types/api';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string, rememberMe: boolean) => Promise<void>;
  register: (
    fullName: string,
    email: string,
    password: string,
    confirmPassword: string
  ) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const profile = await api.me();
      setUser(profile);
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (getStoredToken()) {
      void refreshUser();
    } else {
      // Also probe cookie session once in case HttpOnly cookie is present
      api
        .me()
        .then((profile) => setUser(profile))
        .catch(() => setUser(null))
        .finally(() => setLoading(false));
    }
  }, [refreshUser]);

  const login = useCallback(async (email: string, password: string, rememberMe: boolean) => {
    const res = await api.login(email, password, rememberMe);
    setStoredToken(res.access_token);
    setUser(res.user);
  }, []);

  const register = useCallback(
    async (fullName: string, email: string, password: string, confirmPassword: string) => {
      const res = await api.register(fullName, email, password, confirmPassword);
      setStoredToken(res.access_token);
      setUser(res.user);
    },
    []
  );

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session regardless of transient network failure
    } finally {
      setStoredToken(null);
      setUser(null);
    }
  }, []);

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
