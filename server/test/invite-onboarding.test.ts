import { describe, expect, it } from 'vitest';
import { createIdentityEnv } from './identity-support.js';

describe('invite-only onboarding', () => {
  it('creates a pending phone-less account and consumes the invite once', async () => {
    const env = await createIdentityEnv();
    try {
      const invite = await env.service.createInvite(env.clock.now);
      const redeemed = await env.service.redeemInvite(invite.code, env.clock.now);
      expect(redeemed.ticket.length).toBeGreaterThan(20);

      const accounts = await env.sql.query<{
        id: string;
        status: string;
        phone_enc: Uint8Array | null;
      }>('SELECT id, status, phone_enc FROM accounts');
      expect(accounts.rows).toHaveLength(1);
      expect(accounts.rows[0]?.status).toBe('pending');
      expect(accounts.rows[0]?.phone_enc).toBeNull();

      const tickets = await env.sql.query<{
        account_id: string;
        purpose: string;
      }>('SELECT account_id, purpose FROM flow_tickets');
      expect(tickets.rows).toEqual([
        { account_id: accounts.rows[0]?.id, purpose: 'register' },
      ]);

      await expect(
        env.service.redeemInvite(invite.code, env.clock.now),
      ).rejects.toThrow('invalid_invite');
    } finally {
      await env.close();
    }
  });

  it('rejects expired and malformed invites', async () => {
    const env = await createIdentityEnv();
    try {
      const invite = await env.service.createInvite(env.clock.now, 60);
      const afterExpiry = new Date(env.clock.now.getTime() + 61_000);
      await expect(
        env.service.redeemInvite(invite.code, afterExpiry),
      ).rejects.toThrow('invalid_invite');
      await expect(
        env.service.redeemInvite('short', env.clock.now),
      ).rejects.toThrow('invalid_invite');
    } finally {
      await env.close();
    }
  });
});
