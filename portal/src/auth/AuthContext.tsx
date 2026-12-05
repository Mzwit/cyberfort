import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, hasStoredSession, refreshSession, setSessionLostHandler, storeTokens } from "../api/client";
import type { TokenPair, User } from "../api/types";
import { hasPerm, type Perm } from "./rbac";

interface AuthState {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (perm: Perm) => boolean;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(hasStoredSession());

  useEffect(() => {
    setSessionLostHandler(() => setUser(null));
    if (hasStoredSession()) {
      refreshSession()
        .then(async (ok) => (ok ? setUser(await api<User>("/auth/me")) : setUser(null)))
        .catch(() => setUser(null))
        .finally(() => setLoading(false));
    }
    return () => setSessionLostHandler(null);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const t = await api<TokenPair>("/auth/login", { method: "POST", body: { email, password }, auth: false });
    storeTokens(t);
    setUser(await api<User>("/auth/me"));
  }, []);

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } finally {
      storeTokens(null);
      setUser(null);
    }
  }, []);

  const value = useMemo<AuthState>(
    () => ({ user, loading, login, logout, can: (p) => hasPerm(user?.role, p) }),
    [user, loading, login, logout],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
