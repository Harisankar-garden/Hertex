import { useCallback, useEffect, useRef, useState } from 'react';

import { ApiError } from '../api/client';

/** State returned by {@link useAsyncData}. */
export interface AsyncState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  /** True when the last attempt failed because the server was unreachable. */
  offline: boolean;
  /** Re-runs the loader. */
  refresh: () => void;
}

/** Options accepted by {@link useAsyncData}. */
export interface AsyncOptions {
  /** When false the loader is not run and the hook stays idle. */
  enabled?: boolean;
  /** Polling interval in milliseconds. Set to 0 to disable polling. */
  pollMs?: number;
  /** Dependencies that should trigger a reload when they change. */
  deps?: readonly unknown[];
}

/**
 * Runs an async loader and tracks its loading/error state.
 *
 * The loader receives an AbortSignal so in-flight requests are cancelled
 * when the component unmounts or the dependencies change. Stale responses
 * are discarded, which prevents a slow first request from overwriting a
 * faster second one.
 */
export function useAsyncData<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  options: AsyncOptions = {},
): AsyncState<T> {
  const { enabled = true, pollMs = 0, deps = [] } = options;

  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState<string | null>(null);
  const [offline, setOffline] = useState(false);
  const [nonce, setNonce] = useState(0);

  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  const refresh = useCallback(() => setNonce((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    let active = true;

    const run = async (showSpinner: boolean) => {
      if (showSpinner) setLoading(true);
      try {
        const result = await loaderRef.current(controller.signal);
        if (!active || controller.signal.aborted) return;
        setData(result);
        setError(null);
        setOffline(false);
      } catch (cause) {
        if (!active || controller.signal.aborted) return;
        if (cause instanceof ApiError && cause.code === 'aborted') return;
        setError(cause instanceof Error ? cause.message : 'Request failed');
        setOffline(cause instanceof ApiError && cause.isNetworkError);
      } finally {
        if (active && showSpinner) setLoading(false);
      }
    };

    void run(true);

    let timer: ReturnType<typeof setInterval> | undefined;
    if (pollMs > 0) {
      // Poll without the spinner so the UI does not flicker on every tick.
      timer = setInterval(() => void run(false), pollMs);
    }

    return () => {
      active = false;
      controller.abort();
      if (timer) clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, pollMs, nonce, ...deps]);

  return { data, loading, error, offline, refresh };
}
