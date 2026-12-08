import { useState, type FormEvent } from 'react';
import { KeyRound, Loader2, Lock, ShieldCheck, TriangleAlert } from 'lucide-react';

import { useAuth } from '../auth/AuthProvider';
import { isOidcConfigured, startOidcSignIn } from '../auth/oidc';

/**
 * The sign-in screen.
 *
 * Production deployments use OIDC Authorization Code + PKCE: the browser is
 * redirected to the identity provider and returns to `/auth/callback` with a
 * short-lived code. A development sign-in that exchanges a locally issued
 * token for a real session is kept as a fallback when SSO is not configured
 * (or an operator explicitly opts into it).
 *
 * The role is never chosen here: the API resolves it from the presented
 * token, so the console can only show what the identity provider granted.
 */
export function LoginPage() {
  const { signIn } = useAuth();
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const oidcConfigured = isOidcConfigured();
  // When SSO is available the manual token form is hidden behind a link; it is
  // shown by default only when there is no provider to redirect to.
  const [showTokenForm, setShowTokenForm] = useState(!oidcConfigured);

  const handleOidc = async () => {
    setBusy(true);
    setError(null);
    try {
      await startOidcSignIn();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Sign-in failed');
      setBusy(false);
    }
    // On success the browser is navigating away, so the button stays busy.
  };

  const handleDevSignIn = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(token.trim());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-surface-900 via-brand-900 to-surface-900 px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-5 flex h-14 w-14 items-center justify-center rounded-2xl bg-brand-600 shadow-xl shadow-brand-900/50">
            <ShieldCheck className="h-7 w-7 text-white" />
          </div>
          <h1 className="text-2xl font-bold text-white">Hertex</h1>
          <p className="mt-1 text-sm text-white/60">
            Endpoint security management console
          </p>
        </div>

        <div className="card p-6 shadow-overlay">
          {oidcConfigured && !showTokenForm ? (
            <>
              <button
                type="button"
                onClick={handleOidc}
                disabled={busy}
                className="btn-primary w-full"
              >
                {busy ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <KeyRound className="h-4 w-4" />
                )}
                {busy ? 'Redirecting…' : 'Sign in with SSO'}
              </button>
              <p className="mt-4 text-center text-xs text-surface-500 dark:text-surface-400">
                You will be redirected to the identity provider. WebAuthn is required
                for privileged roles.
              </p>
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setShowTokenForm(true);
                }}
                className="mt-4 w-full text-center text-xs text-surface-500 underline-offset-2 hover:underline dark:text-surface-400"
              >
                Use a development token instead
              </button>
            </>
          ) : (
            <form onSubmit={handleDevSignIn}>
              <div className="mb-4 flex items-start gap-2.5 rounded-lg bg-warning-50 p-3 text-xs text-warning-700 dark:bg-warning-900/30 dark:text-warning-200">
                <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  {oidcConfigured
                    ? 'The development token bypasses SSO and must never be used in production.'
                    : 'No OIDC provider is configured. Development sign-in issues a session directly against the admin API.'}
                </span>
              </div>

              <label
                htmlFor="token"
                className="mb-1.5 block text-xs font-medium text-surface-700 dark:text-surface-300"
              >
                Bearer token
              </label>
              <input
                id="token"
                type="password"
                value={token}
                onChange={(event) => setToken(event.target.value)}
                placeholder="OIDC access token"
                className="input"
                autoComplete="off"
              />
              <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
                Your role and permissions are resolved by the API from this token —
                the console never lets you pick one.
              </p>

              {error ? (
                <p
                  role="alert"
                  className="mt-3 rounded-lg bg-danger-50 px-3 py-2 text-xs text-danger-700 dark:bg-danger-900/30 dark:text-danger-200"
                >
                  {error}
                </p>
              ) : null}

              <button
                type="submit"
                disabled={busy || token.trim().length === 0}
                className="btn-primary mt-5 w-full"
              >
                {busy ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Lock className="h-4 w-4" />
                )}
                {busy ? 'Signing in…' : 'Sign in'}
              </button>

              {oidcConfigured ? (
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setShowTokenForm(false);
                  }}
                  className="mt-4 w-full text-center text-xs text-surface-500 underline-offset-2 hover:underline dark:text-surface-400"
                >
                  Back to SSO
                </button>
              ) : null}
            </form>
          )}

          {oidcConfigured && !showTokenForm && error ? (
            <p
              role="alert"
              className="mt-3 rounded-lg bg-danger-50 px-3 py-2 text-xs text-danger-700 dark:bg-danger-900/30 dark:text-danger-200"
            >
              {error}
            </p>
          ) : null}
        </div>

        <p className="mt-6 text-center text-xs text-white/40">
          Protected by mutual TLS and hardware-backed identity
        </p>
      </div>
    </div>
  );
}
