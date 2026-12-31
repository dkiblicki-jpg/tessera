import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MAX_TTL_SECONDS } from '../src/domain.js';
import type { TestEnvironment } from './test-support.js';
import { createTestEnvironment } from './test-support.js';

describe('relay store', () => {
  let env: TestEnvironment;

  beforeAll(async () => {
    env = await createTestEnvironment();
  });

  afterAll(async () => {
    await env.close();
  });

  it('deletes expired envelopes at the TTL boundary and keeps live ones', async () => {
    const now = new Date('2027-01-01T00:00:00.000Z');
    const live = randomUUID();
    const expired = randomUUID();
    const routingId = randomBytes(16);

    const inserted = await env.store.insertEnvelope(
      {
        id: live,
        recipientRoutingId: routingId,
        ciphertext: Buffer.from('opaque-ciphertext-live'),
        ttlSeconds: 600,
      },
      now,
    );
    expect(inserted.expiresAt.toISOString()).toBe('2027-01-01T00:10:00.000Z');

    await env.store.insertEnvelope(
      {
        id: expired,
        recipientRoutingId: routingId,
        ciphertext: Buffer.from('opaque-ciphertext-expired'),
        ttlSeconds: 60,
      },
      now,
    );

    expect(await env.store.countExpired(new Date(now.getTime() + 61_000))).toBe(1);
    const removed = await env.store.sweepExpired(
      new Date(now.getTime() + 61_000),
    );
    expect(removed).toBe(1);

    const pull = await env.store.pull(
      routingId,
      new Date(now.getTime() + 61_000),
      50,
    );
    expect(pull.map((item) => item.id)).toEqual([live]);
  });

  it('clamps nothing silently: the caller must stay within the 7-day ceiling', async () => {
    const now = new Date('2027-01-01T00:00:00.000Z');
    await expect(
      env.store.insertEnvelope(
        {
          id: randomUUID(),
          recipientRoutingId: randomBytes(16),
          ciphertext: Buffer.from('x'),
          ttlSeconds: MAX_TTL_SECONDS + 1,
        },
        now,
      ),
    ).rejects.toThrow();
  });

  it('has no message, chat, contact, attachment, or search table', async () => {
    const tables = await env.db.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables
        WHERE table_schema = 'public'`,
    );
    const names = tables.rows.map((row) => row.table_name).sort();
    expect(names).toEqual([
      'dpop_replays',
      'offline_envelopes',
      'relay_rate_limits',
    ]);
    for (const forbidden of [
      'messages',
      'message_content',
      'chats',
      'conversations',
      'contacts',
      'contact_graph',
      'attachments',
      'media',
      'search_index',
      'backups',
    ]) {
      expect(names).not.toContain(forbidden);
    }
  });

  it('keeps ack_state only as a pending state; ack removes the row', async () => {
    const routingId = randomBytes(16);
    const id = randomUUID();
    await env.store.insertEnvelope(
      {
        id,
        recipientRoutingId: routingId,
        ciphertext: randomBytes(64),
        ttlSeconds: 3600,
      },
      new Date(),
    );
    expect(await env.store.ack(id, routingId)).toBe(true);
    expect(await env.store.countForRouting(routingId)).toBe(0);
    expect(await env.store.ack(id, routingId)).toBe(false);
  });

  it('rejects TTL values outside the allowed range at the SQL boundary', async () => {
    const id = randomUUID();
    await expect(
      env.db.query(
        `INSERT INTO offline_envelopes
           (id, recipient_routing_id, ciphertext, size, created_at, expires_at)
         VALUES ($1, $2, $3, 1, now(), now())`,
        [id, randomBytes(16), Buffer.from([1])],
      ),
    ).rejects.toThrow();

    await expect(
      env.db.query(
        `INSERT INTO offline_envelopes
           (id, recipient_routing_id, ciphertext, size, created_at, expires_at)
         VALUES ($1, $2, $3, 1, now(), now() + interval '8 days')`,
        [randomUUID(), randomBytes(16), Buffer.from([1])],
      ),
    ).rejects.toThrow();
  });
});
