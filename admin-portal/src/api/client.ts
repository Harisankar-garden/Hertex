/**
 * Typed API client for the admin portal.
 *
 * The portal talks to the control-plane admin API through the API gateway.
 * The gateway validates the OIDC JWT and replaces it with a signed
 * `x-gateway-assertion` header, so the browser never sees the internal
 * assertion format — it only sends the bearer token.
 */

/** Base path of the admin API. Vite proxies /v1/admin to the gateway in dev. */
const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/v1/admin';

/** Request timeout in milliseconds. */
const DEFAULT_TIMEOUT_MS = 15_000;

/** Storage key holding the OIDC bearer token. */
const TOKEN_KEY = 'esp.admin.token';

/**
 * Reads the persisted bearer token.
 *
 * The token is attached automatically to every request so page components
 * never have to thread it through the call chain.
 */
export function getStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_KEY);
  } catch {
    // sessionStorage can throw in private browsing modes.
    return null;
  }
}

/** Error raised when the API returns a non-2xx response. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }

  /** True when the caller is not authenticated (or the session expired). */
  get isUnauthenticated(): boolean {
    return this.status === 401;
  }

  /** True when the caller's role lacks the required permission. */
  get isForbidden(): boolean {
    return this.status === 403;
  }

  /** True when the request could not reach the server at all. */
  get isNetworkError(): boolean {
    return this.status === 0;
  }
}

/** Options accepted by {@link request}. */
export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  token?: string | null;
  signal?: AbortSignal;
  timeoutMs?: number;
}

/**
 * Performs a request against the admin API and decodes the JSON response.
 *
 * @throws {ApiError} for transport failures and non-2xx responses.
 */
export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const {
    method = 'GET',
    body,
    token = getStoredToken(),
    signal,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = options;

  // Combine the caller's abort signal with our own timeout so a hung
  // request can never leave the UI spinning forever.
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  const abortListener = () => controller.abort();
  signal?.addEventListener('abort', abortListener);

  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
      credentials: 'same-origin',
    });
  } catch (error) {
    if (signal?.aborted) {
      // The caller cancelled deliberately — surface it as a network error
      // without a confusing "request failed" message.
      throw new ApiError(0, 'aborted', 'Request cancelled');
    }
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new ApiError(0, 'timeout', `Request timed out after ${timeoutMs}ms`);
    }
    throw new ApiError(
      0,
      'network_error',
      error instanceof Error ? error.message : 'Network request failed',
    );
  } finally {
    clearTimeout(timeoutId);
    signal?.removeEventListener('abort', abortListener);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const raw = await response.text();
  let payload: unknown = undefined;
  if (raw.length > 0) {
    try {
      payload = JSON.parse(raw);
    } catch {
      payload = raw;
    }
  }

  if (!response.ok) {
    const errorBody = payload as { error?: string; message?: string } | undefined;
    throw new ApiError(
      response.status,
      errorBody?.error ?? 'http_error',
      errorBody?.message ?? `Request failed with status ${response.status}`,
      payload,
    );
  }

  return payload as T;
}
