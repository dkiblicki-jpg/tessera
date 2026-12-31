import type { EncryptedField } from '../identity/kms.js';
import type { Sql } from '../sql.js';

export type PushProviderName = 'fcm' | 'apns';

export class InvalidPushTokenError extends Error {
  constructor() {
    super('invalid_push_token');
    this.name = 'InvalidPushTokenError';
  }
}

export interface PushProvider {
  /** Must send only a generic wake signal; never message/sender/content. */
  sendWake(token: string): Promise<void>;
}

export interface PushTokenDecryptor {
  decryptField(field: EncryptedField, aad: string): Promise<Buffer>;
}

interface PushTargetRow extends Record<string, unknown> {
  device_id: string;
  account_id: string;
  status: string;
  provider: PushProviderName;
  token_enc: Uint8Array;
  token_key_id: string;
}

export interface PushServiceDeps {
  readonly sql: Sql;
  readonly decryptor: PushTokenDecryptor;
  readonly providers: Partial<Record<PushProviderName, PushProvider>>;
  readonly now?: () => Date;
  readonly minIntervalMs?: number;
}

/**
 * Resolves an opaque routing id to an active device + encrypted push token,
 * decrypts the token, and sends a generic wake through FCM/APNs. No envelope
 * content, sender, message id or attachment is available here.
 */
export class PushService {
  private readonly now: () => Date;
  private readonly lastWake = new Map<string, number>();

  constructor(private readonly deps: PushServiceDeps) {
    this.now = deps.now ?? (() => new Date());
  }

  async wake(routingId: Buffer): Promise<boolean> {
    const result = await this.deps.sql.query<PushTargetRow>(
      `SELECT d.id AS device_id, d.account_id, d.status,
              pt.provider, pt.token_enc, pt.token_key_id
         FROM devices d
         JOIN push_tokens pt ON pt.device_id = d.id
        WHERE d.routing_id = $1
        LIMIT 1`,
      [routingId],
    );
    const target = result.rows[0];
    if (target === undefined || target.status !== 'active') return false;

    const nowMs = this.now().getTime();
    const minInterval = this.deps.minIntervalMs ?? 5_000;
    const last = this.lastWake.get(target.device_id);
    if (last !== undefined && nowMs - last < minInterval) return false;
    this.lastWake.set(target.device_id, nowMs);
    if (this.lastWake.size > 10_000) {
      // Bound memory; only recent coalescing is useful.
      for (const [key, value] of this.lastWake) {
        if (nowMs - value > minInterval * 4) this.lastWake.delete(key);
      }
    }

    const provider = this.deps.providers[target.provider];
    if (provider === undefined) return false;
    let token: string;
    try {
      token = (
        await this.deps.decryptor.decryptField(
          {
            ciphertext: Buffer.from(target.token_enc),
            keyId: target.token_key_id,
          },
          `push-token:${target.account_id}:${target.device_id}`,
        )
      ).toString('utf8');
    } catch {
      return false;
    }

    try {
      await provider.sendWake(token);
      return true;
    } catch (error) {
      if (error instanceof InvalidPushTokenError) {
        await this.deps.sql.query(
          `DELETE FROM push_tokens WHERE device_id = $1 AND account_id = $2`,
          [target.device_id, target.account_id],
        );
      }
      return false;
    }
  }
}
