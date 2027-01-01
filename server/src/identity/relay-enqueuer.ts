import { randomUUID } from 'node:crypto';
import type { KeyService } from './kms.js';

export interface RelayEnvelopeInput {
  readonly id: string;
  readonly recipient_routing_id: string;
  readonly ciphertext: string;
  readonly ttl_seconds?: number;
}

export interface RelayEnqueueResult {
  readonly status: number;
  readonly envelope_id: string;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface RelayEnqueuer {
  enqueue(input: RelayEnvelopeInput): Promise<RelayEnqueueResult>;
}

/**
 * Stores an envelope in the local relay through the relay's internal hook.
 * Used by federation inbound delivery; the public edge must never expose
 * /internal/*.
 */
export class HttpRelayEnqueuer implements RelayEnqueuer {
  private readonly endpoint: URL;

  constructor(
    endpoint: string,
    private readonly keys: KeyService,
    private readonly issuer: string,
    private readonly audience: string,
    private readonly timeoutMs = 5_000,
  ) {
    this.endpoint = new URL(endpoint);
    if (this.endpoint.protocol !== 'https:' && this.endpoint.protocol !== 'http:') {
      throw new Error('relay enqueue endpoint must use HTTP(S)');
    }
  }

  async enqueue(input: RelayEnvelopeInput): Promise<RelayEnqueueResult> {
    const now = new Date();
    const jti = randomUUID();
    const token = await this.keys.signJwt({
      protectedHeader: { typ: 'internal+jwt' },
      payload: {
        iss: this.issuer,
        aud: `${this.audience}:internal`,
        scope: 'relay.enqueue',
        jti,
        iat: Math.floor(now.getTime() / 1000),
        exp: Math.floor(now.getTime() / 1000) + 60,
      },
    });
    let response: Response;
    try {
      response = await fetch(this.endpoint, {
        method: 'POST',
        headers: {
          authorization: `Internal ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify(input),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      throw new Error('relay_enqueue_failed');
    }
    const raw = (await response.json().catch(() => null)) as Partial<RelayEnqueueResult> | null;
    if (
      !response.ok ||
      raw === null ||
      typeof raw.envelope_id !== 'string' ||
      typeof raw.created_at !== 'string' ||
      typeof raw.expires_at !== 'string'
    ) {
      throw new Error(`relay_enqueue_http_${response.status}`);
    }
    return {
      status: response.status,
      envelope_id: raw.envelope_id,
      created_at: raw.created_at,
      expires_at: raw.expires_at,
    };
  }
}
