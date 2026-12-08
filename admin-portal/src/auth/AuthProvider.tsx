import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

import { fetchSession } from '../api/admin';
import { ApiError } from '../api/client';
import type { Permissions, Session } from '../api/types';

/** Token storage key. The token is an OIDC-issued JWT. */
const TOKEN_KEY = 'esp.admin.token';

export interface AuthState {
  /** The authenticated session, or null when signed out. */
  session: Session | null;
  /** True while the initial session is being restored. */
  loading: boolean;
  /** Error raised while restoring the session. */
  error: string | null;
  /** Signs in with a bearer token obtained from the OIDC provider. */
  signIn: (token: string) => Promise<void>;
  /** Signs out and clears all local state. */
  signOut: () => void;
  /** Returns true when the session grants the given permission. */
  can: (permission: keyof Permissions) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

/** Reads the persisted bearer token, if any. */
function readToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_KEY);
  } catch {
    // sessionStorage can throw in private browsing modes.
    return null;
  }
}

/** Persists the bearer token. */
function writeCredentials(token: string): void {
  try {
    window.sessionStorage.setItem(TOKEN_KEY, token);
  } catch {
    // Non-fatal: the session simply will not survive a reload.
  }
}

/** Clears the persisted credentials. */
function clearCredentials(): void {
  try {
    window.sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Non-fatal.
  }
}

/** Provides the authentication session and permission helpers. */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Restore an existing session on mount. The stored token is validated
  // against the API rather than trusted blindly.
  useEffect(() => {
    const token = readToken();
    if (!token) {
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    fetchSession({ token, signal: controller.signal })
      .then((restored) => {
        if (controller.signal.aborted) return;
        setSession(restored);
        setError(null);
      })
      .catch((cause: unknown) => {
        // A cancelled restore (unmount or React StrictMode's double effect)
        // must not be mistaken for an authentication failure, otherwise the
        // sign-in screen flashes before the session arrives.
        if (controller.signal.aborted) return;
        if (cause instanceof ApiError && cause.isUnauthenticated) {
          // The token expired or was revoked — drop it.
          clearCredentials();
        }
        setError(cause instanceof Error ? cause.message : 'Failed to restore session');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, []);

  const signIn = useCallback(async (token: string) => {
    writeCredentials(token);
    try {
      const next = await fetchSession({ token });
      setSession(next);
      setError(null);
    } catch (cause) {
      clearCredentials();
      setSession(null);
      throw cause instanceof Error ? cause : new Error('Sign-in failed');
    }
  }, []);

  const signOut = useCallback(() => {
    clearCredentials();
    setSession(null);
    setError(null);
  }, []);

  const can = useCallback(
    (permission: keyof Permissions): boolean => {
      if (!session) return false;
      return session.permissions?.[permission] === true;
    },
    [session],
  );

  const value = useMemo<AuthState>(
    () => ({ session, loading, error, signIn, signOut, can }),
    [session, loading, error, signIn, signOut, can],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

/** Returns the authentication state. Must be used inside an AuthProvider. */
export function useAuth(): AuthState {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
