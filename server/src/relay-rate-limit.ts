import { createHash } from 'node:crypto';
import type { Sql } from './sql.js';

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly retryAfterSeconds: number;
}

/**
 * Fixed-window relay anti-abuse counters in the relay DB. Buckets are
 * SHA-256(scope + device id), expire with the window, and contain no content,
 * phone, contact or account identifiers. This is a safety valve, not the
 * primary DDoS defense; edge WAF/rate limits remain required.
 */
export class RelayRateLimiter {
  constructor(private readonly sql: Sql) {}

  private bucket(scope: string, deviceId: string): string {
    return createHash('sha256')
      .update(`relay-rate:${scope}:${deviceId}`)
      .digest('hex');
  }

  async consume(
    scope: string,
    deviceId: string,
    limit: number,
    windowSeconds: number,
    now = new Date(),
  ): Promise<RateLimitDecision> {
    if (!Number.isInteger(limit) || limit < 1) throw new Error('invalid rate limit');
    if (!Number.isInteger(windowSeconds) || windowSeconds < 1) {
      throw new Error('invalid rate window');
    }
    const expiresAt = new Date(now.getTime() + windowSeconds * 1000);
    const result = await this.sql.query<{
      count: number;
      expires_at: Date | string;
    }>(
      `INSERT INTO relay_rate_limits
         (bucket, window_started_at, expires_at, count)
       VALUES ($1, $2, $3, 1)
       ON CONFLICT (bucket) DO UPDATE
         SET count = CASE
               WHEN relay_rate_limits.expires_at <= $2 THEN 1
               ELSE relay_rate_limits.count + 1
             END,
             window_started_at = CASE
               WHEN relay_rate_limits.expires_at <= $2 THEN $2
               ELSE relay_rate_limits.window_started_at
             END,
             expires_at = CASE
               WHEN relay_rate_limits.expires_at <= $2 THEN $3
               ELSE relay_rate_limits.expires_at
             END
       RETURNING count, expires_at`,
      [this.bucket(scope, deviceId), now, expiresAt],
    );
    const row = result.rows[0];
    if (row === undefined) throw new Error('rate limit write failed');
    const expires = row.expires_at instanceof Date
      ? row.expires_at
      : new Date(row.expires_at);
    return {
      allowed: row.count <= limit,
      retryAfterSeconds: Math.max(
        1,
        Math.ceil((expires.getTime() - now.getTime()) / 1000),
      ),
    };
  }

  async sweep(now = new Date()): Promise<number> {
    const result = await this.sql.query<{ bucket: string }>(
      `DELETE FROM relay_rate_limits WHERE expires_at < $1 RETURNING bucket`,
      [now],
    );
    return result.rows.length;
  }
}
