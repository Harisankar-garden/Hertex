/**
 * Compact join codes for one-step agent enrollment.
 *
 * A join code bundles everything the installer needs — organisation, enrollment
 * token, control-plane address, the org policy-signing public key and the
 * control-plane CA — into one short, copy-pasteable string:
 *
 *   HRTX1.<base64url(JSON)>
 *
 * The payload uses short keys to keep the code small. The installer
 * (`deploy/windows/install-agent.ps1`) decodes the same format, so this is the
 * only place the encoding is defined for the browser.
 */

/** Prefix that identifies a Hertex join code and its format version. */
export const JOIN_CODE_PREFIX = 'HRTX1.';

/** Input used to build a join code in the console. */
export interface JoinCodeInput {
  /** Organisation UUID the device will enroll into. */
  orgId: string;
  /** Enrollment token (JTI) issued by the admin API. */
  jti: string;
  /** Control-plane gRPC address, e.g. `https://192.168.1.50:50051`. */
  server: string;
  /** ISO-8601 expiry copied from the token response (advisory). */
  expiresAt?: string;
  /** Organisation Ed25519 policy-signing public key (optional). */
  policyKey?: string;
  /** Control-plane CA bundle the agent should pin (optional). */
  caPem?: string;
  /** Hex SHA-256 of one certificate in {@link caPem}. */
  caFingerprint?: string;
  /** Skip TLS validation; set automatically for `http://` lab servers. */
  allowInsecure?: boolean;
}

/** Wire shape decoded by the installer. Short keys keep the code compact. */
export interface JoinCodePayload {
  /** Organisation id. */
  o: string;
  /** Enrollment token (JTI). */
  j: string;
  /** Control-plane address. */
  s: string;
  /** Expiry (ISO-8601), advisory. */
  e?: string;
  /** Policy-signing public key. */
  k?: string;
  /** Control-plane CA bundle (PEM). */
  c?: string;
  /** Hex SHA-256 of a certificate in {@link c}. */
  f?: string;
  /** Allow an insecure (`http://`) control-plane address. */
  i?: boolean;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

/** Builds a `HRTX1.<base64url>` join code from the token response. */
export function encodeJoinCode(input: JoinCodeInput): string {
  const payload: JoinCodePayload = {
    o: input.orgId,
    j: input.jti,
    s: input.server,
  };
  if (input.expiresAt) payload.e = input.expiresAt;
  if (input.policyKey) payload.k = input.policyKey;
  if (input.caPem) payload.c = input.caPem;
  if (input.caFingerprint) payload.f = input.caFingerprint;
  if (input.allowInsecure) payload.i = true;

  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  return `${JOIN_CODE_PREFIX}${toBase64Url(bytes)}`;
}

/** Decodes a join code. Throws when the prefix or payload is invalid. */
export function decodeJoinCode(code: string): JoinCodePayload {
  if (!code.startsWith(JOIN_CODE_PREFIX)) {
    throw new Error(`Join code must start with ${JOIN_CODE_PREFIX}`);
  }

  const encoded = code.slice(JOIN_CODE_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error('Join code contains invalid characters');
  }

  const json = new TextDecoder().decode(fromBase64Url(encoded));
  const payload = JSON.parse(json) as Partial<JoinCodePayload>;
  if (!payload.o || !payload.j || !payload.s) {
    throw new Error('Join code is missing an organisation, token or server');
  }
  return payload as JoinCodePayload;
}

/** True when the control-plane address is plaintext and needs a dev opt-in. */
export function joinCodeNeedsInsecure(server: string): boolean {
  return server.trim().toLowerCase().startsWith('http://');
}
