import { randomUUID } from 'node:crypto';
import {
  createLocalJWKSet,
  decodeJwt,
  jwtVerify,
  type JWK,
} from 'jose';
import { z } from 'zod';
import type { KeyService } from '../identity/kms.js';
import { RateLimiter } from '../identity/rate-limit.js';
import { sha256 } from '../identity/util.js';
import type { Sql } from '../sql.js';

export interface FederationMetadata {
  readonly version: string;
  readonly domain: string;
  readonly endpoint: string;
  readonly server_keys: { readonly keys: readonly Record<string, unknown>[] };
  readonly supported_versions?: readonly string[];
}

export interface FederationPeer extends Record<string, unknown> {
  readonly domain: string;
  readonly endpoint: string;
  readonly server_keys: { readonly keys: readonly Record<string, unknown>[] };
  readonly allowed: boolean;
  readonly discovered_at: Date | string;
  readonly created_at: Date | string;
  readonly last_seen_at?: Date | string | null;
  readonly last_error?: string | null;
}

export interface ResolvedAddress {
  readonly address: string;
  readonly domain: string;
  readonly localpart: string;
  readonly account_id: string;
  readonly status: string;
}

const DOMAIN_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/u;
const FEDERATION_VERSION = 'tessera-federation/1';
const FEDERATION_AUDIENCE = 'tessera-federation';
const FEDERATION_RESPONSE_AUDIENCE = 'tessera-federation-response';
export const FEDERATION_RESPONSE_HEADER = 'x-tessera-federation-response';
const MAX_METADATA_BYTES = 1_000_000;
const RESOLVE_PATH = '/_federation/v1/resolve';
const PREKEYS_PATH = '/_federation/v1/prekeys';
const ENVELOPES_PATH = '/_federation/v1/envelopes';
const IDENTITY_PATH = '/_federation/v1/identity';
const LOCALPART_PATTERN = /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/u;

const FederationResponseClaimsSchema = z.object({
  iss: z.string(),
  aud: z.union([z.string(), z.array(z.string())]),
  iat: z.number().int(),
  exp: z.number().int(),
  jti: z.string().min(16),
  request_jti: z.string().min(16),
  path: z.string(),
  body_sha256: z.string().min(20),
});

const FederationClaimsSchema = z.object({
  iss: z.string(),
  sub: z.string(),
  aud: z.union([z.string(), z.array(z.string())]),
  iat: z.number().int(),
  exp: z.number().int(),
  jti: z.string().min(16),
  method: z.string(),
  path: z.string(),
  body_sha256: z.string().min(20),
  peer: z.string().optional(),
});

/**
 * Federation v1 discovery, allowlist and authenticated address resolution.
 * Discovery alone is not trust: every future prekey/envelope/receipt exchange
 * must pass verifyIncoming and the allowlist.
 */
export class FederationService {
  private readonly now: () => Date;

  constructor(
    private readonly deps: {
      sql: Sql;
      fetchImpl?: typeof fetch;
      keys?: KeyService;
      ownDomain?: string;
      now?: () => Date;
      rateLimitPerMinute?: number;
    },
  ) {
    this.now = deps.now ?? (() => new Date());
    const rateLimitPerMinute = deps.rateLimitPerMinute ?? 120;
    if (
      !Number.isInteger(rateLimitPerMinute) ||
      rateLimitPerMinute < 1 ||
      rateLimitPerMinute > 10_000
    ) {
      throw new Error('federation_rate_limit_invalid');
    }
    this.rateLimitPerMinute = rateLimitPerMinute;
    if (deps.keys !== undefined) {
      this.limiter = new RateLimiter(deps.sql, deps.keys);
    }
  }

  private readonly rateLimitPerMinute: number;
  private readonly limiter?: RateLimiter;

  async discover(domainInput: string): Promise<FederationMetadata> {
    const domain = normalizeDomain(domainInput);
    const fetchImpl = this.deps.fetchImpl ?? fetch;
    let response: Response;
    try {
      response = await fetchImpl(
        `https://${domain}/.well-known/tessera-federation.json`,
        {
          method: 'GET',
          headers: { accept: 'application/json' },
          redirect: 'error',
          signal: AbortSignal.timeout(5_000),
        },
      );
    } catch {
      throw new Error('federation_discovery_failed');
    }
    if (!response.ok) throw new Error('federation_discovery_failed');
    const text = await response.text();
    if (text.length > MAX_METADATA_BYTES) throw new Error('federation_metadata_too_large');
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error('federation_metadata_invalid');
    }
    return validateMetadata(parsed, domain);
  }

  async addPeer(domainInput: string): Promise<FederationPeer> {
    const domain = normalizeDomain(domainInput);
    const metadata = await this.discover(domain);
    const rows = await this.deps.sql.query<FederationPeer>(
      `INSERT INTO federation_peers
         (domain, endpoint, server_keys, allowed, discovered_at, updated_at)
       VALUES ($1, $2, $3::jsonb, true, now(), now())
       ON CONFLICT (domain) DO UPDATE
         SET endpoint = EXCLUDED.endpoint,
             server_keys = EXCLUDED.server_keys,
             allowed = true,
             discovered_at = now(),
             updated_at = now()
       RETURNING domain, endpoint, server_keys, allowed, discovered_at, created_at,
                 last_seen_at, last_error`,
      [domain, metadata.endpoint, JSON.stringify(metadata.server_keys)],
    );
    const peer = rows.rows[0];
    if (peer === undefined) throw new Error('federation_peer_store_failed');
    return normalizePeer(peer);
  }

  async listPeers(): Promise<FederationPeer[]> {
    const rows = await this.deps.sql.query<FederationPeer>(
      `SELECT domain, endpoint, server_keys, allowed, discovered_at, created_at,
              last_seen_at, last_error
         FROM federation_peers
        ORDER BY domain`,
    );
    return rows.rows.map(normalizePeer);
  }

  async removePeer(domainInput: string): Promise<void> {
    const domain = normalizeDomain(domainInput);
    await this.deps.sql.query(
      'DELETE FROM federation_peers WHERE domain = $1',
      [domain],
    );
  }

  /**
   * Fetch fresh metadata for an existing peer and replace its endpoint/key set
   * without changing the allow/block state. This is the key-rotation path.
   */
  async rediscoverPeer(domainInput: string): Promise<FederationPeer> {
    const domain = normalizeDomain(domainInput);
    let metadata: FederationMetadata;
    try {
      metadata = await this.discover(domain);
    } catch (error) {
      await this.deps.sql.query(
        `UPDATE federation_peers
            SET last_error = $2, updated_at = now()
          WHERE domain = $1`,
        [
          domain,
          error instanceof Error ? error.message.slice(0, 200) : 'federation_discovery_failed',
        ],
      );
      throw error;
    }
    const rows = await this.deps.sql.query<FederationPeer>(
      `UPDATE federation_peers
          SET endpoint = $2,
              server_keys = $3::jsonb,
              discovered_at = now(),
              updated_at = now(),
              last_error = NULL
        WHERE domain = $1
        RETURNING domain, endpoint, server_keys, allowed, discovered_at, created_at,
                  last_seen_at, last_error`,
      [domain, metadata.endpoint, JSON.stringify(metadata.server_keys)],
    );
    const peer = rows.rows[0];
    if (peer === undefined) throw new Error('federation_peer_not_found');
    return normalizePeer(peer);
  }

  async setPeerAllowed(domainInput: string, allowed: boolean): Promise<FederationPeer> {
    const domain = normalizeDomain(domainInput);
    const rows = await this.deps.sql.query<FederationPeer>(
      `UPDATE federation_peers
          SET allowed = $2, updated_at = now()
        WHERE domain = $1
        RETURNING domain, endpoint, server_keys, allowed, discovered_at, created_at,
                  last_seen_at, last_error`,
      [domain, allowed],
    );
    const peer = rows.rows[0];
    if (peer === undefined) throw new Error('federation_peer_not_found');
    return normalizePeer(peer);
  }

  /**
   * Resolve a remote address through an allowlisted peer. The request is
   * signed by this organization's server key; the response is accepted over
   * TLS from the allowlisted endpoint (response signing is a follow-up).
   */
  async resolvePeer(
    peerDomainInput: string,
    localpartInput: string,
  ): Promise<ResolvedAddress> {
    const peerDomain = normalizeDomain(peerDomainInput);
    const localpart = normalizeLocalpart(localpartInput);
    const peer = await this.getAllowedPeer(peerDomain);
    const body = { localpart };
    const signed = await this.signRequest(peerDomain, 'POST', RESOLVE_PATH, body);
    const token = signed.token;
    const fetchImpl = this.deps.fetchImpl ?? fetch;
    let response: Response;
    try {
      response = await fetchImpl(`${peer.endpoint.replace(/\/$/u, '')}/resolve`, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          authorization: `Federation ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      });
    } catch {
      throw new Error('federation_resolve_failed');
    }
    if (!response.ok) throw new Error('federation_resolve_failed');
    const raw = (await response.json()) as Partial<ResolvedAddress>;
    await this.verifyPeerResponse(
      peerDomain,
      response.headers.get(FEDERATION_RESPONSE_HEADER) ?? undefined,
      signed.jti,
      RESOLVE_PATH,
      raw,
    );
    if (
      typeof raw.address !== 'string' ||
      typeof raw.domain !== 'string' ||
      typeof raw.localpart !== 'string' ||
      typeof raw.account_id !== 'string' ||
      typeof raw.status !== 'string' ||
      raw.domain !== peerDomain ||
      raw.localpart !== localpart
    ) {
      throw new Error('federation_resolve_invalid');
    }
    await this.notePeerSuccess(peerDomain);
    return raw as ResolvedAddress;
  }

  async resolvePeerPreKeys(
    peerDomainInput: string,
    localpartInput: string,
  ): Promise<{
    address: string;
    domain: string;
    localpart: string;
    account_id: string;
    devices: Array<{
      device_uuid: string;
      routing_id: string;
      bundle: Record<string, unknown>;
    }>;
  }> {
    const peerDomain = normalizeDomain(peerDomainInput);
    const localpart = normalizeLocalpart(localpartInput);
    const peer = await this.getAllowedPeer(peerDomain);
    const body = { localpart };
    const signed = await this.signRequest(peerDomain, 'POST', PREKEYS_PATH, body);
    const token = signed.token;
    const fetchImpl = this.deps.fetchImpl ?? fetch;
    let response: Response;
    try {
      response = await fetchImpl(`${peer.endpoint.replace(/\/$/u, '')}/prekeys`, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          authorization: `Federation ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      });
    } catch {
      throw new Error('federation_prekeys_failed');
    }
    if (!response.ok) throw new Error('federation_prekeys_failed');
    const raw = (await response.json()) as {
      address?: unknown;
      domain?: unknown;
      localpart?: unknown;
      account_id?: unknown;
      devices?: unknown;
    };
    await this.verifyPeerResponse(
      peerDomain,
      response.headers.get(FEDERATION_RESPONSE_HEADER) ?? undefined,
      signed.jti,
      PREKEYS_PATH,
      raw,
    );
    if (
      raw.domain !== peerDomain ||
      raw.localpart !== localpart ||
      typeof raw.address !== 'string' ||
      typeof raw.account_id !== 'string' ||
      !Array.isArray(raw.devices) ||
      raw.devices.length === 0 ||
      raw.devices.some((device) => {
        if (typeof device !== 'object' || device === null) return true;
        const candidate = device as {
          device_uuid?: unknown;
          routing_id?: unknown;
          bundle?: unknown;
        };
        return (
          typeof candidate.device_uuid !== 'string' ||
          typeof candidate.routing_id !== 'string' ||
          typeof candidate.bundle !== 'object' ||
          candidate.bundle === null
        );
      })
    ) {
      throw new Error('federation_prekeys_invalid');
    }
    await this.notePeerSuccess(peerDomain);
    return raw as {
      address: string;
      domain: string;
      localpart: string;
      account_id: string;
      devices: Array<{
        device_uuid: string;
        routing_id: string;
        bundle: Record<string, unknown>;
      }>;
    };
  }

  async resolvePeerDeviceIdentity(
    peerDomainInput: string,
    localpartInput: string,
    deviceUuid: string,
  ): Promise<{
    account_id: string;
    device_uuid: string;
    routing_id: string;
    signal_device_id: number;
    identity_key: string;
  }> {
    const peerDomain = normalizeDomain(peerDomainInput);
    const localpart = normalizeLocalpart(localpartInput);
    const peer = await this.getAllowedPeer(peerDomain);
    const body = { localpart, device_uuid: deviceUuid };
    const signed = await this.signRequest(peerDomain, 'POST', IDENTITY_PATH, body);
    const token = signed.token;
    const fetchImpl = this.deps.fetchImpl ?? fetch;
    let response: Response;
    try {
      response = await fetchImpl(
        `${peer.endpoint.replace(/\/$/u, '')}/identity`,
        {
          method: 'POST',
          headers: {
            accept: 'application/json',
            authorization: `Federation ${token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify(body),
          redirect: 'error',
          signal: AbortSignal.timeout(5_000),
        },
      );
    } catch {
      throw new Error('federation_identity_failed');
    }
    if (!response.ok) throw new Error('federation_identity_failed');
    const raw = (await response.json()) as Partial<{
      account_id: string;
      device_uuid: string;
      routing_id: string;
      signal_device_id: number;
      identity_key: string;
    }>;
    await this.verifyPeerResponse(
      peerDomain,
      response.headers.get(FEDERATION_RESPONSE_HEADER) ?? undefined,
      signed.jti,
      IDENTITY_PATH,
      raw,
    );
    if (
      typeof raw.account_id !== 'string' ||
      raw.device_uuid !== deviceUuid ||
      typeof raw.routing_id !== 'string' ||
      typeof raw.signal_device_id !== 'number' ||
      typeof raw.identity_key !== 'string'
    ) {
      throw new Error('federation_identity_invalid');
    }
    await this.notePeerSuccess(peerDomain);
    return raw as {
      account_id: string;
      device_uuid: string;
      routing_id: string;
      signal_device_id: number;
      identity_key: string;
    };
  }

  async submitEnvelope(
    peerDomainInput: string,
    envelope: {
      readonly id: string;
      readonly recipient_routing_id: string;
      readonly ciphertext: string;
      readonly ttl_seconds?: number;
    },
  ): Promise<{
    envelope_id: string;
    created_at: string;
    expires_at: string;
  }> {
    const peerDomain = normalizeDomain(peerDomainInput);
    const peer = await this.getAllowedPeer(peerDomain);
    const signed = await this.signRequest(
      peerDomain,
      'POST',
      ENVELOPES_PATH,
      envelope,
    );
    const token = signed.token;
    const fetchImpl = this.deps.fetchImpl ?? fetch;
    let response: Response;
    try {
      response = await fetchImpl(
        `${peer.endpoint.replace(/\/$/u, '')}/envelopes`,
        {
          method: 'POST',
          headers: {
            accept: 'application/json',
            authorization: `Federation ${token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify(envelope),
          redirect: 'error',
          signal: AbortSignal.timeout(5_000),
        },
      );
    } catch {
      throw new Error('federation_envelope_failed');
    }
    if (!response.ok) throw new Error('federation_envelope_failed');
    const raw = (await response.json()) as {
      envelope_id?: unknown;
      created_at?: unknown;
      expires_at?: unknown;
    };
    await this.verifyPeerResponse(
      peerDomain,
      response.headers.get(FEDERATION_RESPONSE_HEADER) ?? undefined,
      signed.jti,
      ENVELOPES_PATH,
      raw,
    );
    if (
      typeof raw.envelope_id !== 'string' ||
      typeof raw.created_at !== 'string' ||
      typeof raw.expires_at !== 'string'
    ) {
      throw new Error('federation_envelope_invalid');
    }
    await this.notePeerSuccess(peerDomain);
    return {
      envelope_id: raw.envelope_id,
      created_at: raw.created_at,
      expires_at: raw.expires_at,
    };
  }

  async signResponse(
    requestJti: string,
    path: string,
    body: unknown,
  ): Promise<string> {
    if (this.deps.keys === undefined || this.deps.ownDomain === undefined) {
      throw new Error('federation_signing_unavailable');
    }
    const now = this.now();
    const iat = Math.floor(now.getTime() / 1000);
    return this.deps.keys.signJwt({
      protectedHeader: { typ: 'federation-response+jwt' },
      payload: {
        iss: this.deps.ownDomain,
        aud: FEDERATION_RESPONSE_AUDIENCE,
        iat,
        exp: iat + 60,
        jti: randomUUID(),
        request_jti: requestJti,
        path,
        body_sha256: sha256(
          Buffer.from(JSON.stringify(body), 'utf8'),
        ).toString('base64url'),
      },
    });
  }

  async verifyResponse(
    peerDomainInput: string,
    token: string | undefined,
    requestJti: string,
    path: string,
    body: unknown,
  ): Promise<void> {
    if (token === undefined || token.trim() === '') {
      throw new Error('federation_response_missing');
    }
    const peerDomain = normalizeDomain(peerDomainInput);
    const peer = await this.getAllowedPeer(peerDomain);
    let claims: z.infer<typeof FederationResponseClaimsSchema>;
    try {
      const verified = await jwtVerify(
        token,
        createLocalJWKSet({
          keys: peer.server_keys.keys as unknown as JWK[],
        }),
        {
          issuer: peerDomain,
          audience: FEDERATION_RESPONSE_AUDIENCE,
          typ: 'federation-response+jwt',
          algorithms: ['ES256'],
          clockTolerance: 5,
          currentDate: this.now(),
        },
      );
      claims = FederationResponseClaimsSchema.parse(verified.payload);
    } catch {
      throw new Error('federation_response_invalid');
    }
    if (claims.request_jti !== requestJti || claims.path !== path) {
      throw new Error('federation_response_mismatch');
    }
    const bodyHash = sha256(
      Buffer.from(JSON.stringify(body), 'utf8'),
    ).toString('base64url');
    if (claims.body_sha256 !== bodyHash) {
      throw new Error('federation_response_mismatch');
    }
    if (claims.exp * 1000 <= this.now().getTime()) {
      throw new Error('federation_response_expired');
    }
  }

  /**
   * Verify an inbound signed federation request against the allowlist. The
   * JWT body hash binds the method/path/body; the JTI is one-shot.
   */
  async verifyIncoming(
    authorization: string | undefined,
    method: string,
    path: string,
    body: unknown,
  ): Promise<{ sender: string; jti: string }> {
    const match = /^Federation ([A-Za-z0-9._~+/=-]+)$/u.exec(authorization ?? '');
    if (match?.[1] === undefined) throw new Error('federation_auth_missing');
    const token = match[1];
    let unverified: { iss?: unknown };
    try {
      unverified = decodeJwt(token) as { iss?: unknown };
    } catch {
      throw new Error('federation_auth_invalid');
    }
    if (typeof unverified.iss !== 'string') {
      throw new Error('federation_auth_invalid');
    }
    const sender = normalizeDomain(unverified.iss);
    const peer = await this.getAllowedPeer(sender);
    const now = this.now();
    if (this.limiter !== undefined) {
      await this.limiter.consume(
        'federation-inbound',
        sender,
        this.rateLimitPerMinute,
        60,
        now,
      );
    }
    let claims: z.infer<typeof FederationClaimsSchema>;
    try {
      const verified = await jwtVerify(
        token,
        createLocalJWKSet({
          keys: peer.server_keys.keys as unknown as JWK[],
        }),
        {
          issuer: sender,
          audience: FEDERATION_AUDIENCE,
          typ: 'federation+jwt',
          algorithms: ['ES256'],
          clockTolerance: 5,
          currentDate: this.now(),
        },
      );
      claims = FederationClaimsSchema.parse(verified.payload);
    } catch {
      throw new Error('federation_auth_invalid');
    }
    if (claims.method !== method || claims.path !== path) {
      throw new Error('federation_request_mismatch');
    }
    const bodyHash = sha256(
      Buffer.from(JSON.stringify(body), 'utf8'),
    ).toString('base64url');
    if (claims.body_sha256 !== bodyHash) {
      throw new Error('federation_body_mismatch');
    }
    if (claims.exp * 1000 <= now.getTime()) throw new Error('federation_auth_expired');
    const replay = await this.deps.sql.query(
      `INSERT INTO federation_replays (jti_hash, expires_at)
       VALUES ($1, $2)
       ON CONFLICT (jti_hash) DO NOTHING
       RETURNING jti_hash`,
      [sha256(claims.jti), new Date(claims.exp * 1000)],
    );
    if (replay.rows.length === 0) throw new Error('federation_replay');
    await this.notePeerSuccess(sender);
    return { sender, jti: claims.jti };
  }

  private async verifyPeerResponse(
    peerDomain: string,
    token: string | undefined,
    requestJti: string,
    path: string,
    body: unknown,
  ): Promise<void> {
    try {
      await this.verifyResponse(peerDomain, token, requestJti, path, body);
    } catch (error) {
      await this.notePeerError(
        peerDomain,
        error instanceof Error ? error.message : 'federation_response_invalid',
      );
      throw error;
    }
  }

  private async notePeerError(domain: string, message: string): Promise<void> {
    await this.deps.sql.query(
      `UPDATE federation_peers
          SET last_error = $2, updated_at = now()
        WHERE domain = $1`,
      [domain, message.slice(0, 200)],
    );
  }

  private async notePeerSuccess(domain: string): Promise<void> {
    await this.deps.sql.query(
      `UPDATE federation_peers
          SET last_seen_at = now(), last_error = NULL
        WHERE domain = $1`,
      [domain],
    );
  }

  /**
   * Persist the last failure for the peer named in the (unverified) token issuer
   * so operators can see signature/replay/expiry/rate-limit failures in the
   * admin UI. This never trusts the token for anything else.
   */
  async noteIncomingFailure(
    authorization: string | undefined,
    message: string,
  ): Promise<void> {
    const match = /^Federation ([A-Za-z0-9._~+/=-]+)$/u.exec(authorization ?? '');
    if (match?.[1] === undefined) return;
    try {
      const unverified = decodeJwt(match[1]) as { iss?: unknown };
      if (typeof unverified.iss !== 'string') return;
      const domain = normalizeDomain(unverified.iss);
      await this.deps.sql.query(
        `UPDATE federation_peers
            SET last_error = $2, updated_at = now()
          WHERE domain = $1`,
        [domain, message.slice(0, 200)],
      );
    } catch {
      // A malformed token has no peer to attribute the failure to.
    }
  }

  private async getAllowedPeer(domain: string): Promise<FederationPeer> {
    const rows = await this.deps.sql.query<FederationPeer>(
      `SELECT domain, endpoint, server_keys, allowed, discovered_at, created_at,
              last_seen_at, last_error
         FROM federation_peers
        WHERE domain = $1 AND allowed = true`,
      [domain],
    );
    const peer = rows.rows[0];
    if (peer === undefined) throw new Error('federation_peer_not_allowed');
    return normalizePeer(peer);
  }

  private async signRequest(
    peerDomain: string,
    method: string,
    path: string,
    body: unknown,
  ): Promise<{ token: string; jti: string }> {
    if (this.deps.keys === undefined || this.deps.ownDomain === undefined) {
      throw new Error('federation_signing_unavailable');
    }
    const now = this.now();
    const iat = Math.floor(now.getTime() / 1000);
    const jti = randomUUID();
    const token = await this.deps.keys.signJwt({
      protectedHeader: { typ: 'federation+jwt' },
      payload: {
        iss: this.deps.ownDomain,
        sub: this.deps.ownDomain,
        aud: FEDERATION_AUDIENCE,
        iat,
        exp: iat + 60,
        jti,
        method,
        path,
        peer: peerDomain,
        body_sha256: sha256(
          Buffer.from(JSON.stringify(body), 'utf8'),
        ).toString('base64url'),
      },
    });
    return { token, jti };
  }
}

export function federationMetadata(
  domain: string,
  endpoint: string,
  serverKeys: { keys: readonly Record<string, unknown>[] },
): FederationMetadata {
  return {
    version: FEDERATION_VERSION,
    domain,
    endpoint,
    server_keys: serverKeys,
    supported_versions: [FEDERATION_VERSION],
  };
}

/**
 * Stable, operator-comparable fingerprints for a peer's federation signing
 * keys. `kid` is included in the display but not in the fingerprint itself.
 */
export function federationKeyFingerprints(
  serverKeys: { readonly keys: readonly Record<string, unknown>[] },
): string[] {
  return serverKeys.keys.map((key) => {
    const kid = typeof key.kid === 'string' ? key.kid : '?';
    const material = JSON.stringify([
      key.kty ?? null,
      key.crv ?? null,
      key.x ?? null,
      key.y ?? null,
    ]);
    const hex = sha256(Buffer.from(material, 'utf8'))
      .toString('hex')
      .toUpperCase()
      .match(/../gu)!
      .join(':');
    return `${kid}: ${hex}`;
  });
}

export function parseFederatedAddress(input: string): {
  localpart: string;
  domain: string;
} {
  const address = input.trim().toLowerCase();
  const at = address.lastIndexOf('@');
  if (at <= 0 || at === address.length - 1) {
    throw new Error('federation_address_invalid');
  }
  return {
    localpart: normalizeLocalpart(address.slice(0, at)),
    domain: normalizeDomain(address.slice(at + 1)),
  };
}

function normalizePeer(peer: FederationPeer): FederationPeer {
  const raw = peer.server_keys as unknown;
  if (typeof raw !== 'string') return peer;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('federation_peer_keys_invalid');
  }
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    !Array.isArray((parsed as { keys?: unknown }).keys)
  ) {
    throw new Error('federation_peer_keys_invalid');
  }
  return {
    ...peer,
    server_keys: parsed as { readonly keys: readonly Record<string, unknown>[] },
  };
}

function normalizeDomain(input: string): string {
  const domain = input.trim().toLowerCase();
  if (!DOMAIN_PATTERN.test(domain)) {
    throw new Error('federation_domain_invalid');
  }
  return domain;
}

function normalizeLocalpart(input: string): string {
  const localpart = input.trim().toLowerCase();
  if (!LOCALPART_PATTERN.test(localpart)) {
    throw new Error('federation_localpart_invalid');
  }
  return localpart;
}

function validateMetadata(value: unknown, expectedDomain: string): FederationMetadata {
  if (typeof value !== 'object' || value === null) {
    throw new Error('federation_metadata_invalid');
  }
  const metadata = value as Partial<FederationMetadata>;
  if (metadata.version !== FEDERATION_VERSION) {
    throw new Error('federation_version_unsupported');
  }
  if (metadata.domain !== expectedDomain) {
    throw new Error('federation_domain_mismatch');
  }
  if (typeof metadata.endpoint !== 'string') {
    throw new Error('federation_metadata_invalid');
  }
  let endpoint: URL;
  try {
    endpoint = new URL(metadata.endpoint);
  } catch {
    throw new Error('federation_endpoint_invalid');
  }
  if (endpoint.protocol !== 'https:' || endpoint.hostname !== expectedDomain) {
    throw new Error('federation_endpoint_invalid');
  }
  const keys = metadata.server_keys?.keys;
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new Error('federation_keys_invalid');
  }
  for (const key of keys) {
    if (
      typeof key !== 'object' ||
      key === null ||
      'd' in key ||
      key.kty !== 'EC' ||
      key.crv !== 'P-256'
    ) {
      throw new Error('federation_keys_invalid');
    }
  }
  return metadata as FederationMetadata;
}
