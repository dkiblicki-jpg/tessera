import {
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { FcmPushProvider } from '../src/push/fcm.js';
import { ApnsPushProvider } from '../src/push/apns.js';
import { buildPushApp } from '../src/push/http.js';
import {
  InvalidPushTokenError,
  PushService,
  type PushProvider,
} from '../src/push/service.js';
import {
  contextFromAccessToken,
  createIdentityEnv,
  registerAccount,
} from './identity-support.js';

class RecordingProvider implements PushProvider {
  readonly tokens: string[] = [];
  failNext = false;
  invalidNext = false;

  async sendWake(token: string): Promise<void> {
    this.tokens.push(token);
    if (this.invalidNext) {
      this.invalidNext = false;
      throw new InvalidPushTokenError();
    }
    if (this.failNext) {
      this.failNext = false;
      throw new Error('provider_unavailable');
    }
  }
}

describe('push service', () => {
  it('resolves an opaque routing id, decrypts one token, sends a generic wake, and deletes invalid tokens', async () => {
    const env = await createIdentityEnv();
    try {
      const account = await registerAccount(env, '+14155550120');
      const auth = contextFromAccessToken(account.tokens.access_token);
      const token = `fcm:${randomBytes(8).toString('hex')}:${randomBytes(8).toString('hex')}`;
      await env.service.registerPushToken(auth, 'fcm', token);
      const provider = new RecordingProvider();
      const push = new PushService({
        sql: env.sql,
        decryptor: env.keys,
        providers: { fcm: provider },
        now: () => env.clock.now,
        minIntervalMs: 5_000,
      });

      await expect(push.wake(auth.routingId)).resolves.toBe(true);
      expect(provider.tokens).toEqual([token]);
      // Coalescing prevents a wake storm.
      await expect(push.wake(auth.routingId)).resolves.toBe(false);
      env.clock.now = new Date(env.clock.now.getTime() + 6_000);
      provider.invalidNext = true;
      await expect(push.wake(auth.routingId)).resolves.toBe(false);
      const rows = await env.db.query<{ count: string }>(
        `SELECT count(*)::text AS count FROM push_tokens WHERE device_id = $1`,
        [auth.deviceId],
      );
      expect(rows.rows[0]?.count).toBe('0');
    } finally {
      await env.close();
    }
  });

  it('exposes an internal generic-wake endpoint without content fields', async () => {
    const env = await createIdentityEnv();
    let app: ReturnType<typeof buildPushApp> | undefined;
    try {
      const account = await registerAccount(env, '+14155550121');
      const auth = contextFromAccessToken(account.tokens.access_token);
      await env.service.registerPushToken(auth, 'fcm', `fcm-${randomBytes(16).toString('hex')}`);
      const provider = new RecordingProvider();
      const pushService = new PushService({
        sql: env.sql,
        decryptor: env.keys,
        providers: { fcm: provider },
        now: () => env.clock.now,
      });
      app = buildPushApp({ service: pushService, logger: false });
      await app.ready();
      const response = await app.inject({
        method: 'POST',
        url: '/internal/push/wake',
        payload: { routing_id: auth.routingId.toString('base64url') },
      });
      expect(response.statusCode).toBe(202);
      expect(provider.tokens).toHaveLength(1);
      const bad = await app.inject({
        method: 'POST',
        url: '/internal/push/wake',
        payload: { routing_id: 'not-a-routing-id' },
      });
      expect(bad.statusCode).toBe(400);
    } finally {
      if (app !== undefined) await app.close();
      await env.close();
    }
  });
});

describe('FCM provider', () => {
  it('sends data-only generic wake and classifies unregistered tokens', async () => {
    const requests: Array<{ url: string; body: string }> = [];
    let status = 200;
    const fakeFetch = (async (
      input: Parameters<typeof fetch>[0],
      init?: Parameters<typeof fetch>[1],
    ) => {
      requests.push({
        url: String(input),
        body: String(init?.body ?? ''),
      });
      return new Response(null, { status });
    }) as typeof fetch;
    const fcmKey = generateKeyPairSync('ec', { namedCurve: 'P-256' })
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString();
    const provider = new FcmPushProvider(
      {
        projectId: 'demo-project',
        clientEmail: 'fcm@example.com',
        privateKey: fcmKey,
      },
      {
        fetchImpl: fakeFetch,
        accessTokenProvider: async () => 'test-access-token',
      },
    );
    await provider.sendWake('fcm-token');
    expect(requests[0]?.url).toContain('/projects/demo-project/messages:send');
    const body = JSON.parse(requests[0]!.body) as {
      message: { token: string; data: Record<string, string> };
    };
    expect(body.message.token).toBe('fcm-token');
    expect(body.message.data).toEqual({ t: 'wake' });
    expect(JSON.stringify(body)).not.toContain('sender');

    status = 404;
    await expect(provider.sendWake('gone')).rejects.toBeInstanceOf(
      InvalidPushTokenError,
    );
  });
});

describe('APNs provider', () => {
  it('rejects malformed device tokens before opening an HTTP/2 connection', async () => {
    const keyPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pem = keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const provider = new ApnsPushProvider({
      teamId: 'ABCDE12345',
      keyId: 'ABCDE12345',
      privateKey: pem,
      topic: 'com.tessera.app',
    });
    await expect(provider.sendWake('not-a-token')).rejects.toBeInstanceOf(
      InvalidPushTokenError,
    );
    // Ensure the test generated a usable EC private key, not a fixture secret.
    expect(createPrivateKey(pem).asymmetricKeyType).toBe('ec');
  });
});
