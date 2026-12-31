import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import postgres from 'postgres';
import WebSocket from 'ws';
import { buildApp } from '../src/app.js';
import { EnvelopeStore } from '../src/envelope-store.js';
import { createPostgresSql } from '../src/postgres.js';
import { RelayHub } from '../src/relay-hub.js';
import { PostgresWakeBus } from '../src/wake-bus.js';
import {
  createTestDevice,
  createTestEnvironment,
  makeDpopProof,
  signAccessToken,
  WakeRecorder,
  type TestDevice,
  type TestEnvironment,
} from './test-support.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

async function headers(
  env: TestEnvironment,
  device: TestDevice,
  method: string,
  path: string,
) {
  const token = await signAccessToken(env, device);
  const proof = await makeDpopProof({
    method,
    htu: `${env.publicOrigin}${path}`,
    accessToken: token,
    device,
  });
  return { authorization: `DPoP ${token}`, dpop: proof };
}

describe.skipIf(databaseUrl === undefined)('live two-instance relay', () => {
  it('delivers a wake from instance A to a WebSocket on instance B', async () => {
    const pg = postgres(databaseUrl!);
    try {
      for (const migration of [
        '../migrations/relay/001_relay.sql',
        '../migrations/relay/002_rate_limits.sql',
      ]) {
        await pg.unsafe(
          await readFile(fileURLToPath(new URL(migration, import.meta.url)), 'utf8'),
        );
      }
    } finally {
      await pg.end({ timeout: 5 });
    }

    const auth = await createTestEnvironment();
    const liveSql = createPostgresSql(databaseUrl!);
    const store = new EnvelopeStore(liveSql);
    const wake = new WakeRecorder();
    const hubA = new RelayHub();
    const hubB = new RelayHub();
    const channel = `relay_live_${randomBytes(8).toString('hex')}`;
    const busA = new PostgresWakeBus(databaseUrl!, hubA, channel);
    const busB = new PostgresWakeBus(databaseUrl!, hubB, channel);
    const appA = buildApp({
      authenticator: auth.authenticator,
      store,
      wakePublisher: wake,
      hub: hubA,
      wakeBus: busA,
      logger: false,
    });
    const appB = buildApp({
      authenticator: auth.authenticator,
      store,
      wakePublisher: wake,
      hub: hubB,
      wakeBus: busB,
      logger: false,
    });
    await appA.ready();
    await appB.ready();
    await busB.start();
    const address = await appB.listen({ host: '127.0.0.1', port: 0 });
    const wsUrl = `${String(address).replace(/^http/u, 'ws')}/v1/relay/ws`;
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const ws = new WebSocket(wsUrl, {
      headers: await headers(auth, bob, 'GET', '/v1/relay/ws'),
    });
    const nextMessage = (): Promise<string> =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ws timeout')), 5_000);
        ws.once('message', (data) => {
          clearTimeout(timer);
          resolve(String(data));
        });
        ws.once('error', (error) => {
          clearTimeout(timer);
          reject(error);
        });
      });

    try {
      const connected = JSON.parse(await nextMessage()) as { type: string };
      expect(connected.type).toBe('connected');

      const wakeFrame = nextMessage();
      const upload = await appA.inject({
        method: 'POST',
        url: '/v1/relay/envelopes',
        headers: await headers(auth, alice, 'POST', '/v1/relay/envelopes'),
        payload: {
          id: randomUUID(),
          recipient_routing_id: bob.routingId.toString('base64url'),
          ciphertext: randomBytes(512).toString('base64url'),
          ttl_seconds: 3600,
        },
      });
      expect(upload.statusCode).toBe(201);
      const wakeMessage = JSON.parse(await wakeFrame) as Record<string, unknown>;
      expect(wakeMessage).toEqual({ type: 'wake' });
    } finally {
      ws.close();
      await appA.close();
      await appB.close();
      await busA.close();
      await busB.close();
      await auth.close();
      await liveSql.close();
    }
  });
});
