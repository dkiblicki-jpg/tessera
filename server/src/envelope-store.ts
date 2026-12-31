import {
  DEFAULT_TTL_SECONDS,
  EnvelopeConflictError,
  EnvelopeQuotaError,
  type EnvelopeInput,
  type EnvelopeMetadata,
  type StoredEnvelope,
  assertEnvelopeInput,
} from './domain.js';
import type { Sql } from './sql.js';

export interface EnvelopeStoreOptions {
  /** Safety valve against filling the relay DB for one recipient device. */
  readonly maxEnvelopesPerRouting?: number;
  readonly maxBytesPerRouting?: number;
}

export const DEFAULT_MAX_ENVELOPES_PER_ROUTING = 10_000;
export const DEFAULT_MAX_BYTES_PER_ROUTING = 64 * 1024 * 1024;

interface EnvelopeRow extends Record<string, unknown> {
  id: string;
  recipient_routing_id: Uint8Array;
  ciphertext: Uint8Array;
  size: number;
  created_at: Date | string;
  expires_at: Date | string;
}

interface MetadataRow extends Record<string, unknown> {
  id: string;
  recipient_routing_id: Uint8Array;
  created_at: Date | string;
  expires_at: Date | string;
}

function asBuffer(value: Uint8Array | Buffer): Buffer {
  return Buffer.isBuffer(value) ? value : Buffer.from(value);
}

function asDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

export interface InsertEnvelopeResult extends EnvelopeMetadata {
  readonly inserted: boolean;
}

/**
 * Relay storage. It has no sender parameter, no account foreign key, no content
 * index and no message history. The only indexed columns are the recipient
 * routing id and expiry, which are required for pull/purge.
 */
export class EnvelopeStore {
  private readonly maxEnvelopesPerRouting: number;
  private readonly maxBytesPerRouting: number;

  constructor(
    private readonly sql: Sql,
    options: EnvelopeStoreOptions = {},
  ) {
    this.maxEnvelopesPerRouting =
      options.maxEnvelopesPerRouting ?? DEFAULT_MAX_ENVELOPES_PER_ROUTING;
    this.maxBytesPerRouting =
      options.maxBytesPerRouting ?? DEFAULT_MAX_BYTES_PER_ROUTING;
    if (this.maxEnvelopesPerRouting < 1 || this.maxBytesPerRouting < 1) {
      throw new Error('invalid relay storage quota');
    }
  }

  async insertEnvelope(
    input: EnvelopeInput,
    now: Date = new Date(),
  ): Promise<InsertEnvelopeResult> {
    const expiresAt = assertEnvelopeInput(input, now);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const result = await this.sql.transaction<
        InsertEnvelopeResult | null
      >(async (tx) => {
        const existing = await tx.query<MetadataRow>(
          `SELECT id, recipient_routing_id, created_at, expires_at
             FROM offline_envelopes
            WHERE id = $1`,
          [input.id],
        );
        if (existing.rows[0] !== undefined) {
          if (
            !asBuffer(existing.rows[0].recipient_routing_id).equals(
              input.recipientRoutingId,
            )
          ) {
            throw new EnvelopeConflictError();
          }
          return this.toMetadata(existing.rows[0], false);
        }

        const usage = await tx.query<{ count: string; bytes: string }>(
          `SELECT count(*)::text AS count,
                  COALESCE(sum(size), 0)::text AS bytes
             FROM offline_envelopes
            WHERE recipient_routing_id = $1`,
          [input.recipientRoutingId],
        );
        const count = Number(usage.rows[0]?.count ?? '0');
        const bytes = Number(usage.rows[0]?.bytes ?? '0');
        if (
          count >= this.maxEnvelopesPerRouting ||
          bytes + input.ciphertext.length > this.maxBytesPerRouting
        ) {
          throw new EnvelopeQuotaError();
        }

        const inserted = await tx.query<MetadataRow>(
          `INSERT INTO offline_envelopes
             (id, recipient_routing_id, ciphertext, size, created_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (id) DO NOTHING
           RETURNING id, recipient_routing_id, created_at, expires_at`,
          [
            input.id,
            input.recipientRoutingId,
            input.ciphertext,
            input.ciphertext.length,
            now,
            expiresAt,
          ],
        );
        if (inserted.rows[0] !== undefined) {
          return this.toMetadata(inserted.rows[0], true);
        }

        const raced = await tx.query<MetadataRow>(
          `SELECT id, recipient_routing_id, created_at, expires_at
             FROM offline_envelopes
            WHERE id = $1`,
          [input.id],
        );
        if (raced.rows[0] === undefined) {
          // A concurrent ack removed the conflicting row; retry the whole
          // transaction so a duplicate upload cannot retain a tombstone.
          return null;
        }
        if (
          !asBuffer(raced.rows[0].recipient_routing_id).equals(
            input.recipientRoutingId,
          )
        ) {
          throw new EnvelopeConflictError();
        }
        return this.toMetadata(raced.rows[0], false);
      });
      if (result !== null) return result;
    }
    throw new EnvelopeConflictError();
  }

  async pull(
    recipientRoutingId: Buffer,
    now: Date,
    limit: number,
  ): Promise<StoredEnvelope[]> {
    const result = await this.sql.query<EnvelopeRow>(
      `SELECT id, recipient_routing_id, ciphertext, size, created_at, expires_at
         FROM offline_envelopes
        WHERE recipient_routing_id = $1
          AND expires_at > $2
          AND ack_state = 'pending'
        ORDER BY created_at ASC, id ASC
        LIMIT $3`,
      [recipientRoutingId, now, limit],
    );

    return result.rows.map((row) => ({
      id: row.id,
      recipientRoutingId: asBuffer(row.recipient_routing_id),
      ciphertext: asBuffer(row.ciphertext),
      size: row.size,
      createdAt: asDate(row.created_at),
      expiresAt: asDate(row.expires_at),
    }));
  }

  /**
   * Delete immediately after ack. No sender, ciphertext or ack history is
   * retained. The caller must present the recipient routing id from its
   * authenticated session, so one device cannot ack another device's queue.
   */
  async ack(id: string, recipientRoutingId: Buffer): Promise<boolean> {
    const result = await this.sql.query<{ id: string }>(
      `DELETE FROM offline_envelopes
        WHERE id = $1 AND recipient_routing_id = $2
        RETURNING id`,
      [id, recipientRoutingId],
    );
    return result.rows.length > 0;
  }

  /**
   * Internal account/device-deletion hook. It removes pending envelopes for
   * revoked devices by their opaque routing ids. The endpoint is network-
   * internal and authenticated by the auth service's signed internal JWT.
   */
  async drainRoutingIds(routingIds: readonly Buffer[]): Promise<number> {
    let removed = 0;
    for (const routingId of routingIds) {
      const result = await this.sql.query<{ id: string }>(
        `DELETE FROM offline_envelopes
          WHERE recipient_routing_id = $1
          RETURNING id`,
        [routingId],
      );
      removed += result.rows.length;
    }
    return removed;
  }

  async sweepExpired(now: Date, batchSize = 1000): Promise<number> {
    const result = await this.sql.query<{ id: string }>(
      `DELETE FROM offline_envelopes
        WHERE id IN (
          SELECT id FROM offline_envelopes
           WHERE expires_at <= $1
           ORDER BY expires_at ASC
           LIMIT $2
        )
        RETURNING id`,
      [now, batchSize],
    );
    return result.rows.length;
  }

  async ping(): Promise<boolean> {
    const result = await this.sql.query<{ ok: number }>('SELECT 1 AS ok');
    return result.rows[0]?.ok === 1;
  }

  async cleanupReplayCache(now: Date): Promise<number> {
    const result = await this.sql.query<{ jti: string }>(
      `DELETE FROM dpop_replays
        WHERE ctid IN (
          SELECT ctid FROM dpop_replays
           WHERE expires_at <= $1
           ORDER BY expires_at ASC
           LIMIT 1000
        )
        RETURNING jti`,
      [now],
    );
    return result.rows.length;
  }

  async countExpired(now: Date): Promise<number> {
    const result = await this.sql.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM offline_envelopes WHERE expires_at <= $1`,
      [now],
    );
    return Number(result.rows[0]?.count ?? '0');
  }

  async countForRouting(recipientRoutingId: Buffer): Promise<number> {
    const result = await this.sql.query<{ count: string }>(
      `SELECT count(*)::text AS count
         FROM offline_envelopes
        WHERE recipient_routing_id = $1`,
      [recipientRoutingId],
    );
    return Number(result.rows[0]?.count ?? '0');
  }

  private toMetadata(row: MetadataRow, inserted: boolean): InsertEnvelopeResult {
    return {
      id: row.id,
      createdAt: asDate(row.created_at),
      expiresAt: asDate(row.expires_at),
      inserted,
    };
  }
}

export function defaultTtl(ttlSeconds?: number): number {
  return ttlSeconds ?? DEFAULT_TTL_SECONDS;
}
