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
}

const DOMAIN_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/u;
const FEDERATION_VERSION = 'tessera-federation/1';
const MAX_METADATA_BYTES = 1_000_000;

/**
 * Discovery and allowlist for federation v1. It deliberately does not perform
 * address/prekey/envelope exchange yet; those operations must first pass the
 * same allowlist and signed-request checks in a later slice.
 */
export class FederationService {
  constructor(
    private readonly deps: {
      sql: Sql;
      fetchImpl?: typeof fetch;
    },
  ) {}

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
    const metadata = validateMetadata(parsed, domain);
    return metadata;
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
       RETURNING domain, endpoint, server_keys, allowed, discovered_at, created_at`,
      [domain, metadata.endpoint, JSON.stringify(metadata.server_keys)],
    );
    const peer = rows.rows[0];
    if (peer === undefined) throw new Error('federation_peer_store_failed');
    return peer;
  }

  async listPeers(): Promise<FederationPeer[]> {
    const rows = await this.deps.sql.query<FederationPeer>(
      `SELECT domain, endpoint, server_keys, allowed, discovered_at, created_at
         FROM federation_peers
        ORDER BY domain`,
    );
    return rows.rows;
  }

  async removePeer(domainInput: string): Promise<void> {
    const domain = normalizeDomain(domainInput);
    await this.deps.sql.query(
      'DELETE FROM federation_peers WHERE domain = $1',
      [domain],
    );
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

function normalizeDomain(input: string): string {
  const domain = input.trim().toLowerCase();
  if (!DOMAIN_PATTERN.test(domain)) {
    throw new Error('federation_domain_invalid');
  }
  return domain;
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
