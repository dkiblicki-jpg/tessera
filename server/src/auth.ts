import { createHash } from 'node:crypto';
import {
  jwtVerify,
  calculateJwkThumbprint,
  decodeProtectedHeader,
  importJWK,
  type JWK,
  type JWTVerifyGetKey,
} from 'jose';
import { z } from 'zod';
import { decodeRoutingId } from './domain.js';
import type { Sql } from './sql.js';

export class AuthError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'AuthError';
  }
}

export interface AuthContext {
  readonly accountId: string;
  readonly deviceId: string;
  readonly routingId: Buffer;
  readonly scopes: ReadonlySet<string>;
  readonly dpopThumbprint: string;
  readonly expiresAt?: Date;
}

export interface AuthRequest {
  readonly method: string;
  readonly path: string;
  readonly authorization: string | undefined;
  readonly dpop: string | undefined;
}

export interface Authenticator {
  authenticate(request: AuthRequest): Promise<AuthContext>;
}

export interface DpopReplayStore {
  /** Returns false when the proof was already used. */
  consume(thumbprint: string, jti: string, expiresAt: Date): Promise<boolean>;
}

export class SqlDpopReplayStore implements DpopReplayStore {
  constructor(private readonly sql: Sql) {}

  async consume(
    thumbprint: string,
    jti: string,
    expiresAt: Date,
  ): Promise<boolean> {
    const result = await this.sql.query<{ jti: string }>(
      `INSERT INTO dpop_replays (thumbprint, jti, expires_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (thumbprint, jti) DO NOTHING
       RETURNING jti`,
      [thumbprint, jti, expiresAt],
    );
    return result.rows.length === 1;
  }
}

const DpopJwkSchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.string().min(1),
    y: z.string().min(1),
    d: z.undefined().optional(),
  })
  .passthrough();

const AccessClaimsSchema = z.object({
  sub: z.string().min(1),
  device_id: z.string().min(1),
  routing_id: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
  scope: z.string().min(1),
  jti: z.string().min(1),
  exp: z.number().int().positive(),
  cnf: z.object({ jkt: z.string().min(1) }),
});

const DpopClaimsSchema = z.object({
  jti: z.string().min(8).max(256),
  htm: z.string().min(1),
  htu: z.string().url(),
  iat: z.number().int(),
  ath: z.string().min(1).optional(),
});

const allowedClockSkewSeconds = 60;
const proofWindowSeconds = 120;

export interface DeviceAuthenticatorOptions {
  readonly jwks: JWTVerifyGetKey;
  readonly issuer: string;
  readonly audience: string;
  readonly publicOrigin: string;
  readonly replayStore: DpopReplayStore;
  readonly isDeviceActive?: (deviceId: string) => Promise<boolean>;
  readonly now?: () => Date;
}

/**
 * Verifies an auth-service access JWT and a DPoP proof (RFC 9449) bound to it.
 * Access tokens are short-lived and are never accepted without a fresh proof.
 * No sender/account/device identifiers are stored by the relay; they exist
 * only in the request's memory.
 */
export class DeviceAuthenticator implements Authenticator {
  private readonly publicOrigin: string;
  private readonly now: () => Date;

  constructor(private readonly options: DeviceAuthenticatorOptions) {
    this.publicOrigin = new URL(options.publicOrigin).origin;
    this.now = options.now ?? (() => new Date());
  }

  async authenticate(request: AuthRequest): Promise<AuthContext> {
    const token = parseBearer(request.authorization);
    if (token === undefined) throw new AuthError('missing_access_token');
    if (request.dpop === undefined) throw new AuthError('missing_dpop');

    const now = this.now();
    let payload: Record<string, unknown>;
    try {
      const verified = await jwtVerify(token, this.options.jwks, {
        issuer: this.options.issuer,
        audience: this.options.audience,
        algorithms: ['ES256'],
        typ: 'at+jwt',
        clockTolerance: allowedClockSkewSeconds,
        currentDate: now,
      });
      payload = verified.payload as Record<string, unknown>;
    } catch {
      throw new AuthError('invalid_access_token');
    }

    const access = AccessClaimsSchema.safeParse(payload);
    if (!access.success) throw new AuthError('invalid_access_token_claims');
    const claims = access.data;

    if (!claims.scope.split(/\s+/u).includes('session')) {
      throw new AuthError('insufficient_scope');
    }

    const proof = await verifyDpopProof({
      proof: request.dpop,
      method: request.method,
      path: request.path,
      publicOrigin: this.publicOrigin,
      now,
      replayStore: this.options.replayStore,
      accessToken: token,
    });
    if (proof.thumbprint !== claims.cnf.jkt) {
      throw new AuthError('dpop_binding_mismatch');
    }
    if (
      this.options.isDeviceActive !== undefined &&
      !(await this.options.isDeviceActive(claims.device_id))
    ) {
      throw new AuthError('device_revoked');
    }

    try {
      return {
        accountId: claims.sub,
        deviceId: claims.device_id,
        routingId: decodeRoutingId(claims.routing_id),
        scopes: new Set(claims.scope.split(/\s+/u)),
        dpopThumbprint: proof.thumbprint,
        expiresAt: new Date(claims.exp * 1000),
      };
    } catch {
      throw new AuthError('invalid_access_token_claims');
    }
  }

}

export interface VerifyDpopOptions {
  readonly proof: string;
  readonly method: string;
  readonly path: string;
  readonly publicOrigin: string;
  readonly now: Date;
  readonly replayStore: DpopReplayStore;
  /** Access token whose `ath` must be bound when the proof is for a resource. */
  readonly accessToken?: string;
  /** Required DPoP public-key thumbprint, e.g. from a stored device record. */
  readonly expectedThumbprint?: string;
}

export async function verifyDpopProof(
  options: VerifyDpopOptions,
): Promise<{ thumbprint: string; jwk: JWK }> {
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(options.proof);
  } catch {
    throw new AuthError('invalid_dpop');
  }
  if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256') {
    throw new AuthError('invalid_dpop');
  }

  const parsedJwk = DpopJwkSchema.safeParse(header.jwk);
  if (!parsedJwk.success || 'd' in parsedJwk.data) {
    throw new AuthError('invalid_dpop_jwk');
  }

  let key: Awaited<ReturnType<typeof importJWK>>;
  try {
    key = await importJWK(parsedJwk.data as unknown as JWK, 'ES256');
  } catch {
    throw new AuthError('invalid_dpop_jwk');
  }

  let proofPayload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(options.proof, key, {
      algorithms: ['ES256'],
      typ: 'dpop+jwt',
      clockTolerance: allowedClockSkewSeconds,
      currentDate: options.now,
    });
    proofPayload = verified.payload as Record<string, unknown>;
  } catch {
    throw new AuthError('invalid_dpop');
  }

  const parsedProof = DpopClaimsSchema.safeParse(proofPayload);
  if (!parsedProof.success) throw new AuthError('invalid_dpop_claims');
  const dpop = parsedProof.data;

  if (dpop.htm.toUpperCase() !== options.method.toUpperCase()) {
    throw new AuthError('dpop_method_mismatch');
  }
  if (!matchesRequestUri(options.publicOrigin, dpop.htu, options.path)) {
    throw new AuthError('dpop_uri_mismatch');
  }
  if (
    Math.abs(options.now.getTime() / 1000 - dpop.iat) > proofWindowSeconds
  ) {
    throw new AuthError('dpop_stale');
  }

  if (options.accessToken !== undefined) {
    if (dpop.ath === undefined) throw new AuthError('dpop_ath_missing');
    const expectedAth = createHash('sha256')
      .update(options.accessToken, 'ascii')
      .digest('base64url');
    if (dpop.ath !== expectedAth) throw new AuthError('dpop_ath_mismatch');
  } else if (dpop.ath !== undefined) {
    throw new AuthError('unexpected_dpop_ath');
  }

  let thumbprint: string;
  try {
    thumbprint = await calculateJwkThumbprint(
      parsedJwk.data as unknown as JWK,
      'sha256',
    );
  } catch {
    throw new AuthError('invalid_dpop_jwk');
  }

  if (
    options.expectedThumbprint !== undefined &&
    options.expectedThumbprint !== thumbprint
  ) {
    throw new AuthError('dpop_binding_mismatch');
  }

  const replayExpiresAt = new Date(
    Math.max(options.now.getTime(), dpop.iat * 1000) +
      proofWindowSeconds * 1000,
  );
  const accepted = await options.replayStore.consume(
    thumbprint,
    dpop.jti,
    replayExpiresAt,
  );
  if (!accepted) throw new AuthError('dpop_replayed');

  return { thumbprint, jwk: parsedJwk.data as unknown as JWK };
}

function matchesRequestUri(
  publicOrigin: string,
  htu: string,
  path: string,
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(htu);
  } catch {
    return false;
  }
  if (parsed.search !== '' || parsed.hash !== '') return false;
  if (parsed.origin !== new URL(publicOrigin).origin) return false;
  const normalizedPath = path.split('?', 1)[0] ?? path;
  return parsed.pathname === normalizedPath;
}

function parseBearer(authorization: string | undefined): string | undefined {
  if (authorization === undefined) return undefined;
  const match = /^DPoP ([A-Za-z0-9._~+/=-]+)$/.exec(authorization);
  return match?.[1];
}

interface CachedDeviceStatus {
  readonly active: boolean;
  readonly expiresAt: number;
}

/**
 * Relay-side, fail-closed device-status introspection. Every relay request is
 * checked against the auth service, with a short per-device cache to bound
 * auth load. A revoked token is rejected without waiting for its 2-minute exp.
 * Network/auth failures propagate: the relay does not silently accept a token
 * it could not validate.
 */
export class HttpDeviceStatusChecker {
  private readonly cache = new Map<string, CachedDeviceStatus>();
  private readonly now: () => number;

  constructor(
    private readonly endpoint: string,
    private readonly serviceToken: string,
    private readonly cacheTtlMs = 5_000,
    private readonly timeoutMs = 3_000,
    now: () => number = () => Date.now(),
  ) {
    const url = new URL(endpoint);
    if (
      url.protocol !== 'https:' &&
      ![
        'auth',
        'relay',
        'localhost',
        '127.0.0.1',
        '::1',
      ].includes(url.hostname) &&
      !url.hostname.startsWith('auth-') &&
      !url.hostname.startsWith('relay-')
    ) {
      throw new Error('device status endpoint must use HTTPS');
    }
    this.now = now;
  }

  async isDeviceActive(deviceId: string): Promise<boolean> {
    const nowMs = this.now();
    const cached = this.cache.get(deviceId);
    if (cached !== undefined && cached.expiresAt > nowMs) return cached.active;
    if (this.cache.size > 10_000) this.cache.clear();

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(this.endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.serviceToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ device_id: deviceId }),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`device_status_http_${response.status}`);
      }
      const payload = (await response.json()) as { active?: unknown };
      if (typeof payload.active !== 'boolean') {
        throw new Error('invalid_device_status');
      }
      this.cache.set(deviceId, {
        active: payload.active,
        expiresAt: nowMs + this.cacheTtlMs,
      });
      return payload.active;
    } finally {
      clearTimeout(timer);
    }
  }
}
