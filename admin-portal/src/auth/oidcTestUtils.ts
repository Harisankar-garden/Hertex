/**
 * Test-only helpers for the OIDC unit tests.
 *
 * The project does not depend on jsdom or happy-dom, so the tests install a
 * tiny `window` shim backed by an in-memory `Storage` implementation. These
 * helpers are never imported by application code.
 */

/** Minimal in-memory implementation of the browser `Storage` interface. */
export function createMemoryStorage(): Storage {
  const values = new Map<string, string>();

  return {
    get length(): number {
      return values.size;
    },
    clear(): void {
      values.clear();
    },
    getItem(key: string): string | null {
      return values.has(key) ? values.get(key)! : null;
    },
    key(index: number): string | null {
      return Array.from(values.keys())[index] ?? null;
    },
    removeItem(key: string): void {
      values.delete(key);
    },
    setItem(key: string, value: string): void {
      values.set(key, String(value));
    },
  };
}

/** The small slice of `window` the OIDC helpers actually use. */
export interface WindowShim {
  sessionStorage: Storage;
  location: {
    origin: string;
    assign: (url: string) => void;
  };
}

/** Builds a `window`-shaped object suitable for `vi.stubGlobal`. */
export function createWindowShim(
  options: {
    origin?: string;
    sessionStorage?: Storage;
    assign?: (url: string) => void;
  } = {},
): WindowShim {
  return {
    sessionStorage: options.sessionStorage ?? createMemoryStorage(),
    location: {
      origin: options.origin ?? 'https://admin.example.test',
      assign: options.assign ?? (() => undefined),
    },
  };
}

function encodeJwtSegment(value: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Builds an unsigned JWT. Signature verification is out of scope for the
 * browser helpers, so a placeholder signature segment is enough.
 */
export function makeUnsignedJwt(
  payload: Record<string, unknown>,
  header: Record<string, unknown> = { alg: 'none', typ: 'JWT' },
): string {
  return `${encodeJwtSegment(header)}.${encodeJwtSegment(payload)}.signature`;
}

/** Creates a JSON `Response` with the headers a real provider would send. */
export function jsonResponse(body: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
    ...init,
  });
}

/** A fetch implementation shaped like the one `oidc.ts` accepts. */
export type FetchHandler = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Response | Promise<Response>;

/** Wraps a handler so it can be passed where `typeof fetch` is expected. */
export function mockFetch(handler: FetchHandler): typeof fetch {
  return async (input, init) => handler(input, init);
}
