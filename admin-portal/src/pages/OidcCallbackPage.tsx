import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Loader2, ShieldCheck, TriangleAlert } from 'lucide-react';

import { useAuth } from '../auth/AuthProvider';
import { completeOidcSignIn } from '../auth/oidc';

/**
 * Cached completion of the authorization-code exchange.
 *
 * React StrictMode mounts effects twice in development. Sharing one promise
 * keeps the code verifier single-use and prevents the second pass from trying
 * to consume the already-deleted pending record.
 */
let completion: Promise<string> | null = null;

function completeOnce(): Promise<string> {
  completion ??= completeOidcSignIn(window.location.search);
  return completion;
}

/**
 * Handles the redirect back from the identity provider.
 *
 * It exchanges the authorization code (with the stored PKCE verifier), signs in
 * through the normal session path, and sends the operator to the dashboard.
 */
export function OidcCallbackPage() {
  const { signIn } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    completeOnce()
      .then(async (token) => {
        if (cancelled) return;
        await signIn(token);
        if (cancelled) return;
        navigate('/', { replace: true });
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        setError(cause instanceof Error ? cause.message : 'Sign-in failed.');
      });

    return () => {
      cancelled = true;
    };
  }, [navigate, signIn]);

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

        <div className="card p-6 text-center shadow-overlay">
          {error ? (
            <>
              <div className="mx-auto mb-4 flex h-10 w-10 items-center justify-center rounded-full bg-danger-50 text-danger-600 dark:bg-danger-900/40 dark:text-danger-300">
                <TriangleAlert className="h-5 w-5" />
              </div>
              <p
                role="alert"
                className="mx-auto max-w-sm rounded-lg bg-danger-50 px-3 py-2 text-xs text-danger-700 dark:bg-danger-900/30 dark:text-danger-200"
              >
                {error}
              </p>
              <Link
                to="/"
                replace
                className="btn-primary mt-5 inline-flex w-full items-center justify-center"
              >
                Back to sign in
              </Link>
            </>
          ) : (
            <div role="status" aria-live="polite" className="py-4">
              <Loader2 className="mx-auto h-6 w-6 animate-spin text-brand-500" />
              <p className="mt-3 text-sm text-surface-600 dark:text-surface-300">
                Completing sign-in…
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
