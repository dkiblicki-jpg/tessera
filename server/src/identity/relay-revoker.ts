import { randomUUID } from 'node:crypto';
import type { KeyService } from './kms.js';

export type RelayDrainReason =
  | 'account.delete'
  | 'device.revoke'
  | 'device.revoke_all'
  | 'recovery.reset';

export interface RelayRevoker {
  drain(routingIds: readonly Buffer[], reason: RelayDrainReason): Promise<void>;
}

/**
 * Calls the relay's internal drain hook with a short-lived, one-time internal
 * JWT signed by the auth KMS key. The endpoint must be reachable only through
 * mTLS/service mesh; `/internal/*` must never be exposed by the public edge.
 */
export class HttpRelayRevoker implements RelayRevoker {
  private readonly endpoint: URL;

  constructor(
    endpoint: string,
    private readonly keys: KeyService,
    private readonly issuer: string,
    private readonly audience: string,
    private readonly timeoutMs = 5_000,
  ) {
    this.endpoint = new URL(endpoint);
    if (
      this.endpoint.protocol !== 'https:' &&
      !(
        this.endpoint.protocol === 'http:' &&
        (this.endpoint.hostname === 'relay' ||
          this.endpoint.hostname.startsWith('relay-') ||
          this.endpoint.hostname === 'localhost' ||
          this.endpoint.hostname === '127.0.0.1')
      )
    ) {
      throw new Error('relay drain endpoint must use HTTPS or the internal relay host');
    }
  }

  async drain(
    routingIds: readonly Buffer[],
    reason: RelayDrainReason,
  ): Promise<void> {
    if (routingIds.length === 0) return;
    const now = new Date();
    const jti = randomUUID();
    const token = await this.keys.signJwt({
      protectedHeader: { typ: 'internal+jwt' },
      payload: {
        iss: this.issuer,
        aud: `${this.audience}:internal`,
        scope: 'relay.drain',
        jti,
        iat: Math.floor(now.getTime() / 1000),
        exp: Math.floor(now.getTime() / 1000) + 60,
      },
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(this.endpoint, {
        method: 'POST',
        headers: {
          authorization: `Internal ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          routing_ids: routingIds.map((id) => id.toString('base64url')),
          reason,
        }),
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`relay_drain_http_${response.status}`);
    } finally {
      clearTimeout(timer);
    }
  }
}
