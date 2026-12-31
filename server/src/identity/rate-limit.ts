import type { Sql } from '../sql.js';
import type { KeyService } from './kms.js';
import { IdentityRateLimitError } from './util.js';

/**
 * Fixed-window, DB-backed rate limiter for auth/abuse controls. Keys are HMACs
 * of the identifier, so phone numbers/account ids are not stored in plaintext.
 * Edge/WAF limits remain required in front of this service.
 */
export class RateLimiter {
  constructor(
    private readonly sql: Sql,
    private readonly keys: KeyService,
  ) {}

  async consume(
    scope: string,
    identifier: string,
    limit: number,
    windowSeconds: number,
    now: Date,
    executor: Sql = this.sql,
  ): Promise<boolean> {
    const windowMs = windowSeconds * 1000;
    const windowStartMs = Math.floor(now.getTime() / windowMs) * windowMs;
    const windowStart = new Date(windowStartMs);
    const expiresAt = new Date(windowStartMs + windowMs);
    const key = await this.keys.hmac(
      Buffer.from(identifier, 'utf8'),
      `rate:${scope}`,
    );
    const result = await executor.query<{ counter: number }>(
      `INSERT INTO rate_limits (key_hash, window_start, counter, expires_at)
       VALUES ($1, $2, 1, $3)
       ON CONFLICT (key_hash, window_start)
       DO UPDATE SET counter = rate_limits.counter + 1,
                     expires_at = EXCLUDED.expires_at
       RETURNING counter`,
      [key, windowStart, expiresAt],
    );
    const counter = result.rows[0]?.counter;
    if (counter === undefined) return false;
    if (counter > limit) throw new IdentityRateLimitError();
    return true;
  }

  async cleanup(now: Date): Promise<void> {
    await this.sql.query(`DELETE FROM rate_limits WHERE expires_at <= $1`, [now]);
  }
}
