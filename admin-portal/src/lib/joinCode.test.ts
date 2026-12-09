import { describe, expect, it } from 'vitest';

import {
  JOIN_CODE_PREFIX,
  decodeJoinCode,
  encodeJoinCode,
  joinCodeNeedsInsecure,
} from './joinCode';

describe('join codes', () => {
  const input = {
    orgId: '00000000-0000-0000-0000-000000000001',
    jti: '62e3406b-37f5-47ef-a8c4-da252f0c063c',
    server: 'https://192.168.1.50:50051',
    expiresAt: '2026-12-08T05:57:11Z',
  };

  it('encodes the expected prefix', () => {
    expect(encodeJoinCode(input).startsWith(JOIN_CODE_PREFIX)).toBe(true);
  });

  it('round-trips the payload', () => {
    expect(decodeJoinCode(encodeJoinCode(input))).toEqual({
      o: input.orgId,
      j: input.jti,
      s: input.server,
      e: input.expiresAt,
    });
  });

  it('produces a URL-safe, single-token code', () => {
    const code = encodeJoinCode(input);
    expect(code).toMatch(/^HRTX1\.[A-Za-z0-9_-]+$/);
    expect(code).not.toContain('+');
    expect(code).not.toContain('/');
    expect(code).not.toContain('=');
    expect(code.split(/\s/)).toHaveLength(1);
  });

  it('carries the optional policy key and insecure flag', () => {
    const decoded = decodeJoinCode(
      encodeJoinCode({
        ...input,
        server: 'http://192.168.1.50:50051',
        policyKey: 'MCowBQYDK2VwAyEA',
        allowInsecure: true,
      }),
    );
    expect(decoded.k).toBe('MCowBQYDK2VwAyEA');
    expect(decoded.i).toBe(true);
  });

  it('carries the control-plane CA and its fingerprint', () => {
    const cac = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
    const decoded = decodeJoinCode(
      encodeJoinCode({
        ...input,
        caPem: cac,
        caFingerprint: 'a'.repeat(64),
      }),
    );
    expect(decoded.c).toBe(cac);
    expect(decoded.f).toBe('a'.repeat(64));
  });

  it('rejects a code without the prefix', () => {
    expect(() => decodeJoinCode('nope')).toThrow(/must start with/);
  });

  it('rejects an incomplete payload', () => {
    expect(() => decodeJoinCode(`${JOIN_CODE_PREFIX}eyJvIjoieCJ9`)).toThrow(/missing/);
  });

  it('detects plaintext control-plane addresses', () => {
    expect(joinCodeNeedsInsecure('http://10.0.0.5:50051')).toBe(true);
    expect(joinCodeNeedsInsecure('https://10.0.0.5:50051')).toBe(false);
  });
});
