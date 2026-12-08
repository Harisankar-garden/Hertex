/**
 * OIDC Authorization Code + PKCE helpers for the admin portal.
 *
 * The portal is a public SPA client, so it never holds a client secret. It
 * redirects to the identity provider, receives an authorization code, and
 * exchanges it for an access token using a per-login PKCE verifier.
 *
 * The access token is then sent as a bearer token to the admin API. The
 * gateway — not the browser — validates its signature against the provider's
 * JWKS (`-jwt-jwks-url`), so nothing here attempts to verify JWTs.
 */

/** Default scopes requested when VITE_OIDC_SCOPES is not set. */
const DEFAULT_SCOPES = 'openid profile email';

/** How long a pending authorization request remains valid. */
export const PENDING_AUTH_TTL_MS = 10 * 60 * 1000;

/** Prefix for the sessionStorage keys holding pending authorization requests. */
const PENDING_KEY_PREFIX = 'esp.admin.oidc.pending.';

/** Error codes surfaced by the OIDC helpers. */
export type OidcErrorCode =
  | 'not_configured'
  | 'storage_unavailable'
  | 'invalid_discovery'
  | 'discovery_failed'
  | 'idp_error'
  | 'missing_state'
  | 'invalid_state'
  | 'missing_code'
  | 'token_exchange_failed'
  | 'invalid_token_response';

/** A recoverable OIDC failure with a message safe to show to an operator. */
export class OidcError extends Error {
  readonly code: OidcErrorCode;

  constructor(code: OidcErrorCode, message: string) {
    super(message);
    this.name = 'OidcError';
    this.code = code;
  }
}

/** Runtime OIDC configuration resolved from Vite environment variables. */
export interface OidcConfig {
  /** Issuer base, e.g. https://idp.example.com/realms/example. */
  authority: string;
  /** Public SPA client identifier. */
  clientId: string;
  /** Space-delimited scopes. */
  scopes: string;
  /** Absolute callback URL registered with the provider. */
  redirectUri: string;
  /** Optional audience parameter, for providers that require it. */
  audience?: string;
}

/** The subset of the discovery document the portal needs. */
export interface OidcDiscovery {
  authorization_endpoint: string;
  token_endpoint: string;
  issuer?: string;
  jwks_uri?: string;
}

/** A single in-flight authorization request, keyed by state in sessionStorage. */
export interface PendingAuth {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  /** Unix epoch milliseconds when the request was created. */
  createdAt: number;
}

/** The OIDC query parameters returned to the callback route. */
export interface CallbackParams {
  code: string | null;
  state: string | null;
  error: string | null;
  errorDescription: string | null;
}

/** A validated token endpoint response. */
export interface TokenResponse {
  access_token: string;
  token_type: string;
  id_token?: string;
  expires_in?: number;
  scope?: string;
}

/** Returns the browser origin, or a harmless placeholder during tests/SSR. */
function currentOrigin(): string {
  return typeof window === 'undefined' ? 'http://localhost' : window.location.origin;
}

/**
 * Resolves the OIDC configuration.
 *
 * Returns null when the authority or client id is missing, which keeps the
 * development bearer-token sign-in available.
 */
export function resolveOidcConfig(
  env: ImportMetaEnv = import.meta.env,
  origin: string = currentOrigin(),
): OidcConfig | null {
  // Normalise before the emptiness check so a value like "/" or "https://"
  // does not enable SSO with an empty/mangled authority.
  const authority = env.VITE_OIDC_AUTHORITY?.trim().replace(/\/+$/, '') ?? '';
  const clientId = env.VITE_OIDC_CLIENT_ID?.trim();
  if (!authority || !clientId) return null;

  try {
    if (!new URL(authority).host) return null;
  } catch {
    return null;
  }

  const scopes = env.VITE_OIDC_SCOPES?.trim() || DEFAULT_SCOPES;
  const redirectUri = env.VITE_OIDC_REDIRECT_URI?.trim() || `${origin}/auth/callback`;
  const audience = env.VITE_OIDC_AUDIENCE?.trim() || undefined;

  return {
    authority,
    clientId,
    scopes,
    redirectUri,
    audience,
  };
}

/** True when single sign-on is configured for this deployment. */
export function isOidcConfigured(): boolean {
  return resolveOidcConfig() !== null;
}

/**
 * Ensures an endpoint is safe to call from the browser.
 *
 * Production endpoints must use HTTPS. Plain HTTP is accepted only for
 * loopback development providers such as a local Keycloak.
 */
export function validateEndpoint(endpoint: string, label = 'OIDC endpoint'): string {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new OidcError('invalid_discovery', `${label} is not a valid URL.`);
  }

  const loopback =
    url.hostname === 'localhost' ||
    url.hostname === '127.0.0.1' ||
    url.hostname === '::1' ||
    url.hostname === '[::1]';

  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new OidcError(
      'invalid_discovery',
      `${label} must use HTTPS (plain HTTP is allowed only for loopback development).`,
    );
  }

  if (url.username || url.password) {
    throw new OidcError('invalid_discovery', `${label} must not contain credentials.`);
  }

  return url.toString();
}

/** Encodes bytes as unpadded base64url, as required by PKCE and JWT segments. */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Generates a cryptographically random base64url value. */
export function randomBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** Computes the RFC 7636 S256 code challenge for a verifier. */
export async function createPkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(verifier),
  );
  return base64UrlEncode(new Uint8Array(digest));
}

/** Creates a fresh PKCE verifier and its S256 challenge. */
export async function createPkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomBase64Url(32);
  return { verifier, challenge: await createPkceChallenge(verifier) };
}

/**
 * Fetches and validates the provider discovery document.
 *
 * Only the authorize and token endpoints are needed by a browser client.
 */
export async function discoverOidc(
  config: OidcConfig,
  fetchImpl: typeof fetch = fetch,
): Promise<OidcDiscovery> {
  const discoveryUrl = validateEndpoint(
    `${config.authority}/.well-known/openid-configuration`,
    'OIDC discovery URL',
  );

  let response: Response;
  try {
    response = await fetchImpl(discoveryUrl, {
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      cache: 'no-store',
    });
  } catch (cause) {
    throw new OidcError(
      'discovery_failed',
      `Could not reach the identity provider at ${config.authority}. ${
        cause instanceof Error ? cause.message : ''
      }`.trim(),
    );
  }

  if (!response.ok) {
    throw new OidcError(
      'discovery_failed',
      `The identity provider discovery document returned HTTP ${response.status}.`,
    );
  }

  let document: unknown;
  try {
    document = await response.json();
  } catch {
    throw new OidcError('invalid_discovery', 'The discovery document is not valid JSON.');
  }

  if (!isRecord(document)) {
    throw new OidcError('invalid_discovery', 'The discovery document has an unexpected shape.');
  }

  const authorizationEndpoint = document.authorization_endpoint;
  const tokenEndpoint = document.token_endpoint;
  if (typeof authorizationEndpoint !== 'string' || typeof tokenEndpoint !== 'string') {
    throw new OidcError(
      'invalid_discovery',
      'The discovery document is missing authorization_endpoint or token_endpoint.',
    );
  }

  return {
    authorization_endpoint: validateEndpoint(
      authorizationEndpoint,
      'OIDC authorization endpoint',
    ),
    token_endpoint: validateEndpoint(tokenEndpoint, 'OIDC token endpoint'),
    issuer: typeof document.issuer === 'string' ? document.issuer : undefined,
    jwks_uri: typeof document.jwks_uri === 'string' ? document.jwks_uri : undefined,
  };
}

/** Builds the authorization URL for an Authorization Code + PKCE request. */
export function buildAuthorizationUrl(input: {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  scopes: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  audience?: string;
}): string {
  const url = new URL(validateEndpoint(input.authorizationEndpoint));
  const params = url.searchParams;
  params.set('response_type', 'code');
  params.set('client_id', input.clientId);
  params.set('redirect_uri', input.redirectUri);
  params.set('scope', input.scopes);
  params.set('state', input.state);
  params.set('nonce', input.nonce);
  params.set('code_challenge', input.codeChallenge);
  params.set('code_challenge_method', 'S256');
  if (input.audience) params.set('audience', input.audience);
  return url.toString();
}

/** Returns sessionStorage, or throws a user-facing error when unavailable. */
function getSessionStorage(): Storage {
  try {
    const storage = window.sessionStorage;
    if (!storage) throw new Error('sessionStorage is unavailable');
    return storage;
  } catch {
    throw new OidcError(
      'storage_unavailable',
      'Your browser blocked session storage, so single sign-on cannot start.',
    );
  }
}

function pendingKey(state: string): string {
  return `${PENDING_KEY_PREFIX}${state}`;
}

/** Removes expired pending records so storage does not accumulate stale logins. */
function prunePendingAuth(storage: Storage, now: number): void {
  const expired: string[] = [];
  for (let index = 0; index < storage.length; index += 1) {
    const key = storage.key(index);
    if (!key || !key.startsWith(PENDING_KEY_PREFIX)) continue;
    try {
      const parsed: unknown = JSON.parse(storage.getItem(key) ?? '');
      if (!isRecord(parsed) || typeof parsed.createdAt !== 'number') {
        expired.push(key);
      } else if (now - parsed.createdAt > PENDING_AUTH_TTL_MS) {
        expired.push(key);
      }
    } catch {
      expired.push(key);
    }
  }
  for (const key of expired) storage.removeItem(key);
}

/** Persists a pending authorization request keyed by its state value. */
export function storePendingAuth(pending: PendingAuth, now = Date.now()): void {
  const storage = getSessionStorage();
  prunePendingAuth(storage, now);
  try {
    storage.setItem(pendingKey(pending.state), JSON.stringify(pending));
  } catch {
    throw new OidcError(
      'storage_unavailable',
      'Your browser blocked session storage, so single sign-on cannot start.',
    );
  }
}

/**
 * Reads and removes a pending authorization request.
 *
 * Returns null for unknown, malformed, or expired records. A record is always
 * consumed on read so a state value cannot be replayed.
 */
export function readPendingAuth(state: string, now = Date.now()): PendingAuth | null {
  const storage = getSessionStorage();
  const key = pendingKey(state);
  const raw = storage.getItem(key);
  storage.removeItem(key);
  if (!raw) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }

  if (
    !isRecord(parsed) ||
    typeof parsed.state !== 'string' ||
    parsed.state !== state ||
    typeof parsed.nonce !== 'string' ||
    parsed.nonce.length === 0 ||
    typeof parsed.codeVerifier !== 'string' ||
    parsed.codeVerifier.length === 0 ||
    typeof parsed.redirectUri !== 'string' ||
    parsed.redirectUri.length === 0 ||
    typeof parsed.createdAt !== 'number'
  ) {
    return null;
  }

  // Reject stale records and timestamps far in the future (clock tampering).
  if (now - parsed.createdAt > PENDING_AUTH_TTL_MS || parsed.createdAt > now + 60_000) {
    return null;
  }

  return {
    state: parsed.state,
    nonce: parsed.nonce,
    codeVerifier: parsed.codeVerifier,
    redirectUri: parsed.redirectUri,
    createdAt: parsed.createdAt,
  };
}

/** Parses the callback query string without trusting any parameter. */
export function parseCallbackParams(search: string): CallbackParams {
  const params = new URLSearchParams(search);
  return {
    code: params.get('code'),
    state: params.get('state'),
    error: params.get('error'),
    errorDescription: params.get('error_description'),
  };
}

/** Decodes a JWT payload without verifying its signature. */
export function decodeJwtClaims(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length < 3) return null;
  const payload = parts[1];
  if (!payload) return null;

  try {
    const padded = payload.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(padded.padEnd(Math.ceil(padded.length / 4) * 4, '='));
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Validates the token endpoint response.
 *
 * Signature validation is deliberately out of scope: the gateway does that
 * against the provider's JWKS. The browser only checks the contract it needs
 * (bearer access token) and that the ID-token nonce matches this sign-in.
 */
export function validateTokenResponse(raw: unknown, expectedNonce: string): TokenResponse {
  if (!isRecord(raw)) {
    throw new OidcError('invalid_token_response', 'The token endpoint returned an unexpected response.');
  }

  const accessToken = raw.access_token;
  if (typeof accessToken !== 'string' || accessToken.trim().length === 0) {
    throw new OidcError('invalid_token_response', 'The identity provider did not return an access token.');
  }

  const tokenType = raw.token_type;
  if (typeof tokenType !== 'string' || tokenType.trim().toLowerCase() !== 'bearer') {
    throw new OidcError(
      'invalid_token_response',
      'The identity provider did not return a bearer access token.',
    );
  }

  let idToken: string | undefined;
  if (typeof raw.id_token === 'string' && raw.id_token.length > 0) {
    idToken = raw.id_token;
    const claims = decodeJwtClaims(idToken);
    if (!claims) {
      throw new OidcError('invalid_token_response', 'The identity provider returned a malformed ID token.');
    }
    const nonce = claims.nonce;
    // The authorization request always sends a nonce and requests the openid
    // scope, so OIDC Core requires the ID token to echo it. Reject a missing
    // nonce rather than silently accepting a token that cannot be bound to
    // this sign-in attempt.
    if (nonce !== expectedNonce) {
      throw new OidcError(
        'invalid_token_response',
        'The identity provider returned an ID token for a different sign-in attempt.',
      );
    }
  }

  return {
    access_token: accessToken,
    token_type: tokenType,
    id_token: idToken,
    expires_in: typeof raw.expires_in === 'number' ? raw.expires_in : undefined,
    scope: typeof raw.scope === 'string' ? raw.scope : undefined,
  };
}

/** Exchanges an authorization code for tokens at the provider's token endpoint. */
export async function exchangeAuthorizationCode(
  input: {
    tokenEndpoint: string;
    clientId: string;
    code: string;
    codeVerifier: string;
    redirectUri: string;
    expectedNonce: string;
  },
  fetchImpl: typeof fetch = fetch,
): Promise<TokenResponse> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    client_id: input.clientId,
    code_verifier: input.codeVerifier,
  });

  let response: Response;
  try {
    response = await fetchImpl(input.tokenEndpoint, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
      credentials: 'omit',
      cache: 'no-store',
    });
  } catch (cause) {
    throw new OidcError(
      'token_exchange_failed',
      `Could not reach the identity provider token endpoint. ${
        cause instanceof Error ? cause.message : ''
      }`.trim(),
    );
  }

  const text = await response.text();
  let payload: unknown;
  if (text.length > 0) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = undefined;
    }
  }

  if (!response.ok) {
    const providerError = isRecord(payload) ? payload : {};
    const description =
      typeof providerError.error_description === 'string'
        ? providerError.error_description
        : typeof providerError.error === 'string'
          ? providerError.error
          : `the token endpoint returned HTTP ${response.status}`;
    throw new OidcError('token_exchange_failed', `Sign-in failed: ${description}.`);
  }

  return validateTokenResponse(payload, input.expectedNonce);
}

/**
 * Starts an Authorization Code + PKCE sign-in.
 *
 * Generates fresh state, nonce, and PKCE values, stores the pending record,
 * and redirects the browser to the provider.
 */
export async function startOidcSignIn(
  config: OidcConfig | null = resolveOidcConfig(),
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  if (!config) {
    throw new OidcError(
      'not_configured',
      'Single sign-on is not configured. Set VITE_OIDC_AUTHORITY and VITE_OIDC_CLIENT_ID.',
    );
  }

  const discovery = await discoverOidc(config, fetchImpl);
  const state = randomBase64Url(32);
  const nonce = randomBase64Url(32);
  const { verifier, challenge } = await createPkcePair();

  storePendingAuth({
    state,
    nonce,
    codeVerifier: verifier,
    redirectUri: config.redirectUri,
    createdAt: Date.now(),
  });

  const url = buildAuthorizationUrl({
    authorizationEndpoint: discovery.authorization_endpoint,
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scopes: config.scopes,
    state,
    nonce,
    codeChallenge: challenge,
    audience: config.audience,
  });

  window.location.assign(url);
}

/**
 * Completes the callback leg of the flow and returns the access token.
 *
 * The caller is responsible for storing the token through the normal session
 * path (which validates it against the admin API).
 */
export async function completeOidcSignIn(
  search: string,
  config: OidcConfig | null = resolveOidcConfig(),
  fetchImpl: typeof fetch = fetch,
): Promise<string> {
  if (!config) {
    throw new OidcError(
      'not_configured',
      'Single sign-on is not configured. Set VITE_OIDC_AUTHORITY and VITE_OIDC_CLIENT_ID.',
    );
  }

  const params = parseCallbackParams(search);

  if (params.error) {
    const description = params.errorDescription?.trim();
    throw new OidcError(
      'idp_error',
      params.error === 'access_denied'
        ? 'Sign-in was cancelled at the identity provider.'
        : `The identity provider rejected sign-in: ${description || params.error}.`,
    );
  }

  if (!params.state) {
    throw new OidcError(
      'missing_state',
      'The sign-in response is missing its state value. Start sign-in again.',
    );
  }

  const pending = readPendingAuth(params.state);
  if (!pending) {
    throw new OidcError(
      'invalid_state',
      'The sign-in response is unknown or has expired. Start sign-in again.',
    );
  }

  if (!params.code) {
    throw new OidcError(
      'missing_code',
      'The identity provider did not return an authorization code. Start sign-in again.',
    );
  }

  const discovery = await discoverOidc(config, fetchImpl);
  const tokens = await exchangeAuthorizationCode(
    {
      tokenEndpoint: discovery.token_endpoint,
      clientId: config.clientId,
      code: params.code,
      codeVerifier: pending.codeVerifier,
      redirectUri: pending.redirectUri,
      expectedNonce: pending.nonce,
    },
    fetchImpl,
  );

  return tokens.access_token;
}

/** Narrows an unknown JSON value to an object. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
