import { webcrypto } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  OidcError,
  PENDING_AUTH_TTL_MS,
  base64UrlEncode,
  buildAuthorizationUrl,
  completeOidcSignIn,
  createPkceChallenge,
  createPkcePair,
  decodeJwtClaims,
  discoverOidc,
  exchangeAuthorizationCode,
  parseCallbackParams,
  readPendingAuth,
  resolveOidcConfig,
  startOidcSignIn,
  storePendingAuth,
  validateEndpoint,
  validateTokenResponse,
  type OidcConfig,
  type OidcErrorCode,
  type PendingAuth,
} from './oidc';
import {
  createMemoryStorage,
  createWindowShim,
  jsonResponse,
  makeUnsignedJwt,
  mockFetch,
  type FetchHandler,
} from './oidcTestUtils';

const CONFIG: OidcConfig = {
  authority: 'https://idp.example.test/realms/test',
  clientId: 'admin-portal',
  scopes: 'openid profile email',
  redirectUri: 'https://admin.example.test/auth/callback',
};

let storage: Storage;

beforeEach(() => {
  // Node exposes WebCrypto globally, but keep the tests robust on older runtimes.
  if (!globalThis.crypto?.subtle) {
    vi.stubGlobal('crypto', webcrypto);
  }
  storage = createMemoryStorage();
  vi.stubGlobal('window', createWindowShim({ sessionStorage: storage }));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function env(values: Record<string, string | undefined>): ImportMetaEnv {
  return values as unknown as ImportMetaEnv;
}

function expectSyncOidcError(
  fn: () => unknown,
  code: OidcErrorCode,
  message?: RegExp,
): OidcError {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(OidcError);
  const oidcError = caught as OidcError;
  expect(oidcError.code).toBe(code);
  if (message) expect(oidcError.message).toMatch(message);
  return oidcError;
}

async function expectAsyncOidcError(
  promise: Promise<unknown>,
  code: OidcErrorCode,
  message?: RegExp,
): Promise<OidcError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(OidcError);
  const oidcError = caught as OidcError;
  expect(oidcError.code).toBe(code);
  if (message) expect(oidcError.message).toMatch(message);
  return oidcError;
}

describe('resolveOidcConfig', () => {
  const origin = 'https://admin.example.test';

  it('returns null when the authority or client id is missing', () => {
    expect(resolveOidcConfig(env({}), origin)).toBeNull();
    expect(
      resolveOidcConfig(env({ VITE_OIDC_AUTHORITY: 'https://idp.example.test' }), origin),
    ).toBeNull();
    expect(resolveOidcConfig(env({ VITE_OIDC_CLIENT_ID: 'admin-portal' }), origin)).toBeNull();
    expect(
      resolveOidcConfig(
        env({ VITE_OIDC_AUTHORITY: '   ', VITE_OIDC_CLIENT_ID: 'admin-portal' }),
        origin,
      ),
    ).toBeNull();
  });

  it('returns null when the authority is empty after trimming slashes or cannot be parsed', () => {
    for (const authority of ['/', '///', 'https://', 'not a url']) {
      expect(
        resolveOidcConfig(
          env({ VITE_OIDC_AUTHORITY: authority, VITE_OIDC_CLIENT_ID: 'admin-portal' }),
          origin,
        ),
      ).toBeNull();
    }
  });

  it('applies defaults and trims the authority and client id', () => {
    const config = resolveOidcConfig(
      env({
        VITE_OIDC_AUTHORITY: ' https://idp.example.test/realms/test/// ',
        VITE_OIDC_CLIENT_ID: ' admin-portal ',
      }),
      origin,
    );

    expect(config).toMatchObject({
      authority: 'https://idp.example.test/realms/test',
      clientId: 'admin-portal',
      scopes: 'openid profile email',
      redirectUri: 'https://admin.example.test/auth/callback',
    });
    expect(config!.audience).toBeUndefined();
  });

  it('honors explicit scope, redirect URI, and audience overrides', () => {
    const config = resolveOidcConfig(
      env({
        VITE_OIDC_AUTHORITY: 'https://idp.example.test',
        VITE_OIDC_CLIENT_ID: 'admin-portal',
        VITE_OIDC_SCOPES: 'openid',
        VITE_OIDC_REDIRECT_URI: 'https://portal.example.test/callback',
        VITE_OIDC_AUDIENCE: 'admin-api',
      }),
      origin,
    );

    expect(config).toMatchObject({
      scopes: 'openid',
      redirectUri: 'https://portal.example.test/callback',
      audience: 'admin-api',
    });
  });
});

describe('validateEndpoint', () => {
  it('accepts HTTPS endpoints', () => {
    expect(validateEndpoint('https://idp.example.test/auth')).toBe(
      'https://idp.example.test/auth',
    );
  });

  it('accepts HTTP endpoints on loopback hosts for development', () => {
    const endpoints = [
      'http://localhost:8080/auth',
      'http://127.0.0.1:8080/auth',
      'http://[::1]:8080/auth',
    ];

    for (const endpoint of endpoints) {
      expect(validateEndpoint(endpoint)).toBe(new URL(endpoint).toString());
    }
  });

  it('rejects public HTTP endpoints', () => {
    expectSyncOidcError(
      () => validateEndpoint('http://idp.example.test/auth'),
      'invalid_discovery',
      /HTTPS/,
    );
  });

  it('rejects endpoints that embed credentials', () => {
    expectSyncOidcError(
      () => validateEndpoint('https://user:secret@idp.example.test/auth'),
      'invalid_discovery',
      /credentials/,
    );
  });

  it('rejects values that are not URLs', () => {
    expectSyncOidcError(
      () => validateEndpoint('not a url'),
      'invalid_discovery',
      /valid URL/,
    );
  });
});

describe('PKCE helpers', () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

  it('base64UrlEncode produces unpadded base64url', () => {
    expect(base64UrlEncode(new Uint8Array([0xfb, 0xff, 0xff]))).toBe('-___');
    expect(base64UrlEncode(new TextEncoder().encode('hello'))).toBe('aGVsbG8');
  });

  it('createPkceChallenge matches the RFC 7636 S256 test vector', async () => {
    await expect(createPkceChallenge(verifier)).resolves.toBe(challenge);
  });

  it('createPkcePair returns a verifier and its matching challenge', async () => {
    const pair = await createPkcePair();

    expect(pair.verifier.length).toBeGreaterThanOrEqual(43);
    await expect(createPkceChallenge(pair.verifier)).resolves.toBe(pair.challenge);
  });
});

describe('buildAuthorizationUrl', () => {
  const base = {
    authorizationEndpoint: 'https://idp.example.test/auth',
    clientId: 'admin-portal',
    redirectUri: 'https://admin.example.test/auth/callback',
    scopes: 'openid profile',
    state: 'state-1',
    nonce: 'nonce-1',
    codeChallenge: 'challenge-1',
  };

  it('includes every Authorization Code + PKCE parameter and no client secret', () => {
    const url = new URL(buildAuthorizationUrl(base));

    expect(url.origin + url.pathname).toBe(base.authorizationEndpoint);
    expect(Object.fromEntries(url.searchParams)).toMatchObject({
      response_type: 'code',
      client_id: base.clientId,
      redirect_uri: base.redirectUri,
      scope: base.scopes,
      state: base.state,
      nonce: base.nonce,
      code_challenge: base.codeChallenge,
      code_challenge_method: 'S256',
    });
    expect(url.searchParams.has('client_secret')).toBe(false);
  });

  it('includes the audience only when it is configured', () => {
    const withAudience = new URL(
      buildAuthorizationUrl({ ...base, audience: 'admin-api' }),
    );
    expect(withAudience.searchParams.get('audience')).toBe('admin-api');

    const withoutAudience = new URL(buildAuthorizationUrl(base));
    expect(withoutAudience.searchParams.has('audience')).toBe(false);
  });
});

describe('pending authorization storage', () => {
  const now = 1_700_000_000_000;
  const pending: PendingAuth = {
    state: 'state-1',
    nonce: 'nonce-1',
    codeVerifier: 'verifier-1',
    redirectUri: 'https://admin.example.test/auth/callback',
    createdAt: now,
  };

  it('round-trips a record and consumes it on the first read', () => {
    storePendingAuth(pending, now);

    expect(readPendingAuth(pending.state, now)).toEqual(pending);
    expect(readPendingAuth(pending.state, now)).toBeNull();
  });

  it('returns null for an expired record', () => {
    storePendingAuth(pending, now);

    expect(readPendingAuth(pending.state, now + PENDING_AUTH_TTL_MS + 1)).toBeNull();
  });

  it('returns null for a record dated in the future', () => {
    storePendingAuth(pending, now);

    expect(readPendingAuth(pending.state, now - 61_000)).toBeNull();
  });

  it('returns null for malformed JSON and still consumes the record', () => {
    storePendingAuth(pending, now);
    const key = storage.key(0)!;
    storage.setItem(key, 'not json');

    expect(readPendingAuth(pending.state, now)).toBeNull();
    expect(storage.length).toBe(0);
  });

  it('returns null when the stored state does not match the requested state', () => {
    storePendingAuth(pending, now);
    const key = storage.key(0)!;
    storage.setItem(key, JSON.stringify({ ...pending, state: 'other-state' }));

    expect(readPendingAuth(pending.state, now)).toBeNull();
  });

  it('returns null for a record with missing fields', () => {
    storePendingAuth(pending, now);
    const key = storage.key(0)!;
    storage.setItem(key, JSON.stringify({ state: pending.state }));

    expect(readPendingAuth(pending.state, now)).toBeNull();
  });
});

describe('parseCallbackParams', () => {
  it('extracts every callback parameter', () => {
    expect(
      parseCallbackParams(
        '?code=abc&state=xyz&error=access_denied&error_description=User%20denied',
      ),
    ).toEqual({
      code: 'abc',
      state: 'xyz',
      error: 'access_denied',
      errorDescription: 'User denied',
    });
  });

  it('returns nulls for absent parameters', () => {
    expect(parseCallbackParams('')).toEqual({
      code: null,
      state: null,
      error: null,
      errorDescription: null,
    });
  });
});

describe('validateTokenResponse', () => {
  const nonce = 'nonce-123';
  const idToken = makeUnsignedJwt({ sub: 'user-1', nonce });

  it('accepts a bearer token with a matching ID-token nonce', () => {
    const result = validateTokenResponse(
      {
        access_token: 'access-1',
        token_type: 'Bearer',
        id_token: idToken,
        expires_in: 3600,
        scope: 'openid profile',
      },
      nonce,
    );

    expect(result).toMatchObject({
      access_token: 'access-1',
      token_type: 'Bearer',
      id_token: idToken,
      expires_in: 3600,
      scope: 'openid profile',
    });
  });

  it('accepts a case-insensitive bearer token type', () => {
    const result = validateTokenResponse(
      { access_token: 'access-1', token_type: 'bearer' },
      nonce,
    );

    expect(result.token_type).toBe('bearer');
  });

  it('rejects non-bearer token types', () => {
    expectSyncOidcError(
      () => validateTokenResponse({ access_token: 'access-1', token_type: 'DPoP' }, nonce),
      'invalid_token_response',
      /bearer/,
    );
  });

  it('rejects a missing or blank access token', () => {
    expectSyncOidcError(
      () => validateTokenResponse({ token_type: 'Bearer' }, nonce),
      'invalid_token_response',
      /access token/,
    );
    expectSyncOidcError(
      () => validateTokenResponse({ access_token: '   ', token_type: 'Bearer' }, nonce),
      'invalid_token_response',
      /access token/,
    );
  });

  it('rejects a malformed ID token', () => {
    expectSyncOidcError(
      () =>
        validateTokenResponse(
          { access_token: 'access-1', token_type: 'Bearer', id_token: 'not-a-jwt' },
          nonce,
        ),
      'invalid_token_response',
      /malformed ID token/,
    );
  });

  it('rejects an ID token issued for a different nonce', () => {
    const otherIdToken = makeUnsignedJwt({ nonce: 'other-nonce' });

    expectSyncOidcError(
      () =>
        validateTokenResponse(
          { access_token: 'access-1', token_type: 'Bearer', id_token: otherIdToken },
          nonce,
        ),
      'invalid_token_response',
      /different sign-in/,
    );
  });

  it('rejects an ID token that omits the nonce', () => {
    const noNonceIdToken = makeUnsignedJwt({ sub: 'user-1' });

    expectSyncOidcError(
      () =>
        validateTokenResponse(
          { access_token: 'access-1', token_type: 'Bearer', id_token: noNonceIdToken },
          nonce,
        ),
      'invalid_token_response',
      /different sign-in/,
    );
  });

  it('rejects non-object responses', () => {
    expectSyncOidcError(
      () => validateTokenResponse(null, nonce),
      'invalid_token_response',
    );
    expectSyncOidcError(
      () => validateTokenResponse([], nonce),
      'invalid_token_response',
    );
  });
});

describe('decodeJwtClaims', () => {
  it('decodes the payload of an unsigned JWT', () => {
    const token = makeUnsignedJwt({
      sub: 'user-1',
      roles: ['admin'],
      nested: { ok: true },
    });

    expect(decodeJwtClaims(token)).toEqual({
      sub: 'user-1',
      roles: ['admin'],
      nested: { ok: true },
    });
  });

  it('returns null for malformed tokens', () => {
    expect(decodeJwtClaims('header.payload')).toBeNull();
    expect(decodeJwtClaims('header.!!!.signature')).toBeNull();
    expect(decodeJwtClaims('header.bm90LWpzb24.signature')).toBeNull();
  });

  it('returns null when the payload is not a JSON object', () => {
    expect(decodeJwtClaims('header.WzEsMl0.signature')).toBeNull();
  });
});

describe('discoverOidc', () => {
  const discovery = {
    issuer: CONFIG.authority,
    authorization_endpoint: `${CONFIG.authority}/protocol/openid-connect/auth`,
    token_endpoint: `${CONFIG.authority}/protocol/openid-connect/token`,
    jwks_uri: `${CONFIG.authority}/protocol/openid-connect/certs`,
  };

  it('fetches and validates the discovery document', async () => {
    const handler = vi.fn<FetchHandler>();
    handler.mockResolvedValue(jsonResponse(discovery));

    const result = await discoverOidc(CONFIG, mockFetch(handler));

    expect(result).toEqual(discovery);
    expect(handler).toHaveBeenCalledTimes(1);

    const [url, init] = handler.mock.calls[0]!;
    expect(String(url)).toBe(`${CONFIG.authority}/.well-known/openid-configuration`);
    expect(init).toMatchObject({
      credentials: 'omit',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    });
  });

  it('rejects a discovery document that is not valid JSON', async () => {
    await expectAsyncOidcError(
      discoverOidc(CONFIG, mockFetch(() => new Response('not json', { status: 200 }))),
      'invalid_discovery',
      /not valid JSON/,
    );
  });

  it('rejects a non-OK discovery response', async () => {
    await expectAsyncOidcError(
      discoverOidc(CONFIG, mockFetch(() => new Response('', { status: 503 }))),
      'discovery_failed',
      /HTTP 503/,
    );
  });

  it('rejects a discovery document missing required endpoints', async () => {
    await expectAsyncOidcError(
      discoverOidc(CONFIG, mockFetch(() => jsonResponse({ issuer: CONFIG.authority }))),
      'invalid_discovery',
      /missing authorization_endpoint/,
    );
  });

  it('rejects discovery endpoints that are not HTTPS', async () => {
    await expectAsyncOidcError(
      discoverOidc(
        CONFIG,
        mockFetch(() =>
          jsonResponse({
            authorization_endpoint: 'http://idp.example.test/auth',
            token_endpoint: 'http://idp.example.test/token',
          }),
        ),
      ),
      'invalid_discovery',
      /HTTPS/,
    );
  });

  it('reports network failures', async () => {
    await expectAsyncOidcError(
      discoverOidc(
        CONFIG,
        mockFetch(() => {
          throw new Error('offline');
        }),
      ),
      'discovery_failed',
      /offline/,
    );
  });
});

describe('exchangeAuthorizationCode', () => {
  const tokenEndpoint = `${CONFIG.authority}/protocol/openid-connect/token`;
  const input = {
    tokenEndpoint,
    clientId: CONFIG.clientId,
    code: 'authorization-code',
    codeVerifier: 'pkce-verifier',
    redirectUri: CONFIG.redirectUri,
    expectedNonce: 'nonce-123',
  };

  it('posts the authorization code with PKCE and returns the tokens', async () => {
    const handler = vi.fn<FetchHandler>();
    handler.mockResolvedValue(
      jsonResponse({
        access_token: 'access-1',
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'openid',
      }),
    );

    const result = await exchangeAuthorizationCode(input, mockFetch(handler));

    expect(result).toMatchObject({
      access_token: 'access-1',
      token_type: 'Bearer',
      expires_in: 3600,
      scope: 'openid',
    });

    const [url, init] = handler.mock.calls[0]!;
    expect(String(url)).toBe(tokenEndpoint);
    expect(init?.method).toBe('POST');
    expect(init?.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
    });

    const body = new URLSearchParams(String(init?.body));
    expect(body.get('grant_type')).toBe('authorization_code');
    expect(body.get('code')).toBe(input.code);
    expect(body.get('code_verifier')).toBe(input.codeVerifier);
    expect(body.get('client_id')).toBe(input.clientId);
    expect(body.get('redirect_uri')).toBe(input.redirectUri);
    expect(body.get('client_secret')).toBeNull();
  });

  it('surfaces provider error details', async () => {
    const handler = vi.fn<FetchHandler>();
    handler.mockResolvedValue(
      new Response(
        JSON.stringify({
          error: 'invalid_grant',
          error_description: 'authorization code expired',
        }),
        { status: 400 },
      ),
    );

    await expectAsyncOidcError(
      exchangeAuthorizationCode(input, mockFetch(handler)),
      'token_exchange_failed',
      /authorization code expired/,
    );
  });

  it('falls back to the provider error code when no description is sent', async () => {
    const handler = vi.fn<FetchHandler>();
    handler.mockResolvedValue(
      new Response(JSON.stringify({ error: 'server_error' }), { status: 500 }),
    );

    await expectAsyncOidcError(
      exchangeAuthorizationCode(input, mockFetch(handler)),
      'token_exchange_failed',
      /server_error/,
    );
  });

  it('reports network failures', async () => {
    await expectAsyncOidcError(
      exchangeAuthorizationCode(
        input,
        mockFetch(() => {
          throw new Error('connection refused');
        }),
      ),
      'token_exchange_failed',
      /connection refused/,
    );
  });

  it('rejects a successful response without an access token', async () => {
    const handler = vi.fn<FetchHandler>();
    handler.mockResolvedValue(jsonResponse({ token_type: 'Bearer' }));

    await expectAsyncOidcError(
      exchangeAuthorizationCode(input, mockFetch(handler)),
      'invalid_token_response',
      /access token/,
    );
  });
});

describe('completeOidcSignIn', () => {
  it('requires OIDC configuration', async () => {
    const handler = vi.fn<FetchHandler>();

    await expectAsyncOidcError(
      completeOidcSignIn('?code=abc&state=xyz', null, mockFetch(handler)),
      'not_configured',
      /not configured/,
    );
    expect(handler).not.toHaveBeenCalled();
  });

  it('maps identity provider errors', async () => {
    const handler = vi.fn<FetchHandler>();

    await expectAsyncOidcError(
      completeOidcSignIn('?error=access_denied&state=xyz', CONFIG, mockFetch(handler)),
      'idp_error',
      /cancelled/,
    );
    await expectAsyncOidcError(
      completeOidcSignIn(
        '?error=invalid_scope&error_description=Bad%20scope&state=xyz',
        CONFIG,
        mockFetch(handler),
      ),
      'idp_error',
      /Bad scope/,
    );
    expect(handler).not.toHaveBeenCalled();
  });

  it('rejects a callback without a state value', async () => {
    const handler = vi.fn<FetchHandler>();

    await expectAsyncOidcError(
      completeOidcSignIn('?code=abc', CONFIG, mockFetch(handler)),
      'missing_state',
      /missing its state/,
    );
    expect(handler).not.toHaveBeenCalled();
  });

  it('rejects an unknown or expired state value', async () => {
    const handler = vi.fn<FetchHandler>();

    await expectAsyncOidcError(
      completeOidcSignIn('?code=abc&state=unknown', CONFIG, mockFetch(handler)),
      'invalid_state',
      /unknown or has expired/,
    );
    expect(handler).not.toHaveBeenCalled();
  });

  it('rejects a callback without an authorization code', async () => {
    const pending: PendingAuth = {
      state: 'known-state',
      nonce: 'nonce-1',
      codeVerifier: 'verifier-1',
      redirectUri: CONFIG.redirectUri,
      createdAt: Date.now(),
    };
    storePendingAuth(pending);
    const handler = vi.fn<FetchHandler>();

    await expectAsyncOidcError(
      completeOidcSignIn('?state=known-state', CONFIG, mockFetch(handler)),
      'missing_code',
      /authorization code/,
    );
    expect(handler).not.toHaveBeenCalled();
  });
});

describe('startOidcSignIn', () => {
  it('stores pending auth and redirects with the PKCE challenge', async () => {
    const assign = vi.fn();
    vi.stubGlobal('window', createWindowShim({ sessionStorage: storage, assign }));

    const handler = vi.fn<FetchHandler>();
    handler.mockResolvedValue(
      jsonResponse({
        authorization_endpoint: `${CONFIG.authority}/protocol/openid-connect/auth`,
        token_endpoint: `${CONFIG.authority}/protocol/openid-connect/token`,
      }),
    );

    await startOidcSignIn(CONFIG, mockFetch(handler));

    expect(assign).toHaveBeenCalledTimes(1);
    const redirect = new URL(String(assign.mock.calls[0]![0]));
    expect(redirect.origin + redirect.pathname).toBe(
      `${CONFIG.authority}/protocol/openid-connect/auth`,
    );
    expect(redirect.searchParams.get('response_type')).toBe('code');
    expect(redirect.searchParams.get('client_id')).toBe(CONFIG.clientId);
    expect(redirect.searchParams.get('redirect_uri')).toBe(CONFIG.redirectUri);
    expect(redirect.searchParams.get('scope')).toBe(CONFIG.scopes);
    expect(redirect.searchParams.get('code_challenge_method')).toBe('S256');
    expect(redirect.searchParams.has('client_secret')).toBe(false);

    const state = redirect.searchParams.get('state');
    const nonce = redirect.searchParams.get('nonce');
    expect(state).toBeTruthy();
    expect(nonce).toBeTruthy();

    const stored = readPendingAuth(state!, Date.now());
    expect(stored).not.toBeNull();
    expect(stored!.nonce).toBe(nonce);
    await expect(createPkceChallenge(stored!.codeVerifier)).resolves.toBe(
      redirect.searchParams.get('code_challenge'),
    );
  });

  it('requires OIDC configuration', async () => {
    const handler = vi.fn<FetchHandler>();

    await expectAsyncOidcError(
      startOidcSignIn(null, mockFetch(handler)),
      'not_configured',
      /not configured/,
    );
    expect(handler).not.toHaveBeenCalled();
  });
});
