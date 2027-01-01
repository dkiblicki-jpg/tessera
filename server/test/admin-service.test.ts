import { randomUUID } from 'node:crypto';
import { hash as hashArgon2, argon2id } from 'argon2';
import { authenticator } from 'otplib';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { registerAdminRoutes } from '../src/admin/http.js';
import { AdminService } from '../src/admin/service.js';
import { createIdentityEnv } from './identity-support.js';

function totp(secret: string, now: Date): string {
  return authenticator
    .create({
      ...authenticator.allOptions(),
      epoch: now.getTime(),
      window: 1,
    })
    .generate(secret);
}

async function makeAdmin(
  env: Awaited<ReturnType<typeof createIdentityEnv>>,
): Promise<{ service: AdminService; secret: string }> {
  const id = randomUUID();
  const secret = authenticator.generateSecret(32);
  const encrypted = await env.keys.encryptField(
    Buffer.from(secret, 'utf8'),
    `admin-totp:${id}`,
  );
  const passwordHash = await hashArgon2('correct horse battery staple', {
    type: argon2id,
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
  });
  await env.sql.query(
    `INSERT INTO admin_users
       (id, username, password_hash, totp_secret_enc, totp_secret_key_id)
     VALUES ($1, $2, $3, $4, $5)`,
    [id, 'admin', passwordHash, encrypted.ciphertext, encrypted.keyId],
  );
  return {
    service: new AdminService({
      sql: env.sql,
      keys: env.keys,
      identity: env.service,
      now: () => env.clock.now,
    }),
    secret,
  };
}

describe('AdminService', () => {
  it('authenticates password+TOTP, stores a session, and creates invites', async () => {
    const env = await createIdentityEnv();
    try {
      const { service: admin, secret } = await makeAdmin(env);
      const login = await admin.authenticate(
        'admin',
        'correct horse battery staple',
        totp(secret, env.clock.now),
      );
      expect(login.sessionToken.length).toBeGreaterThan(20);
      const context = await admin.getSession(login.sessionToken);
      expect(context?.username).toBe('admin');

      const invite = await admin.createInvite('alice');
      expect(invite.code.length).toBeGreaterThan(20);
      expect(await admin.listInvites()).toHaveLength(1);

      await expect(
        admin.authenticate('admin', 'wrong password', totp(secret, env.clock.now)),
      ).rejects.toThrow('invalid_admin_credentials');

      await admin.logout(login.sessionToken);
      expect(await admin.getSession(login.sessionToken)).toBeUndefined();
    } finally {
      await env.close();
    }
  });

  it('serves the admin login and invite pages with session/CSRF protection', async () => {
    const env = await createIdentityEnv();
    const app = Fastify();
    try {
      const { service: admin, secret } = await makeAdmin(env);
      registerAdminRoutes(app, { service: admin, secureCookies: false });
      const loginPage = await app.inject({ method: 'GET', url: '/admin/login' });
      expect(loginPage.statusCode).toBe(200);
      expect(loginPage.body).toContain('TOTP code');

      const login = await app.inject({
        method: 'POST',
        url: '/admin/login',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({
          username: 'admin',
          password: 'correct horse battery staple',
          totp: totp(secret, env.clock.now),
        }).toString(),
      });
      expect(login.statusCode).toBe(303);
      const cookie = String(login.headers['set-cookie']).split(';')[0]!;
      const me = await admin.getSession(cookie.split('=')[1]!);
      expect(me).toBeDefined();

      const page = await app.inject({
        method: 'GET',
        url: '/admin',
        headers: { cookie },
      });
      expect(page.statusCode).toBe(200);
      expect(page.body).toContain('Signed in as');

      const invite = await app.inject({
        method: 'POST',
        url: '/admin/invites',
        headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({ csrf: me!.csrfToken, localpart: 'bob' }).toString(),
      });
      expect(invite.statusCode).toBe(200);
      expect(invite.body).toContain('Invitation created');
    } finally {
      await app.close();
      await env.close();
    }
  });
});
