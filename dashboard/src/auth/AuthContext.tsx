import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  applyTokenPair,
  clearAuthTokens,
  getRefreshToken,
  hasRefreshToken,
  refreshAccessToken,
  setAuthHandlers,
  type ApiError,
} from "../services/api";
import { resetPreferences } from "../settings/clientSettings";
import type { TokenUser } from "../types/api";

type AuthStatus = "loading" | "authenticated" | "anonymous";

interface AuthValue {
  status: AuthStatus;
  user: TokenUser | null;
  isAdmin: boolean;
  canOperate: boolean;
  bootError: string | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUser] = useState<TokenUser | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);

  useEffect(() => {
    setAuthHandlers({
      onTokensChanged: (pair) => setUser(pair.user),
      onAuthLost: () => {
        setUser(null);
        setStatus("anonymous");
      },
    });
    return () => setAuthHandlers({});
  }, []);

  useEffect(() => {
    let active = true;
    const restore = async () => {
      if (!hasRefreshToken()) {
        if (active) setStatus("anonymous");
        return;
      }
      try {
        const pair = await refreshAccessToken();
        if (!active) return;
        if (pair) {
          setUser(pair.user);
          setStatus("authenticated");
        } else {
          setBootError("Your session could not be restored. Sign in again.");
          setStatus("anonymous");
        }
      } catch {
        if (!active) return;
        setBootError("The backend could not be reached while restoring your session.");
        setStatus("anonymous");
      }
    };
    void restore();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const pair = await api.auth.login(username, password);
    applyTokenPair(pair);
    setUser(pair.user);
    setBootError(null);
    setStatus("authenticated");
  }, []);

  const logout = useCallback(async () => {
    const refresh = getRefreshToken();
    try {
      // Send both the in-memory access token (header) and the refresh token so
      // the backend can revoke the session even if the access token expired.
      await api.auth.logout(refresh);
    } catch {
      // Revocation is best effort; local credentials are always cleared.
    }
    clearAuthTokens();
    resetPreferences();
    setUser(null);
    setStatus("anonymous");
  }, []);

  const changePassword = useCallback(async (currentPassword: string, newPassword: string) => {
    const pair = await api.auth.changePassword(currentPassword, newPassword);
    applyTokenPair(pair);
    setUser(pair.user);
  }, []);

  const value = useMemo<AuthValue>(
    () => ({
      status,
      user,
      isAdmin: user?.role === "admin",
      canOperate: user?.role === "admin" || user?.role === "operator",
      bootError,
      login,
      logout,
      changePassword,
    }),
    [status, user, bootError, login, logout, changePassword],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider");
  return value;
}

export function authErrorMessage(error: unknown): string {
  if (error && typeof error === "object" && "code" in error) {
    const apiError = error as ApiError;
    if (apiError.code === "invalid_credentials") return "Invalid username or password.";
    if (apiError.code === "account_locked") return "This account is temporarily locked. Try again later.";
    if (apiError.code === "network_error") return apiError.message;
    return apiError.message;
  }
  return "Sign in failed.";
}
