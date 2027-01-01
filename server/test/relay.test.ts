import { randomBytes, randomUUID } from 'node:crypto';
import { SignJWT, createLocalJWKSet } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../src/app.js';
import { EnvelopeQuotaError } from '../src/domain.js';
import { EnvelopeStore } from '../src/envelope-store.js';
import { SqlDpopReplayStore } from '../src/auth.js';
import { InternalAuthenticator } from '../src/internal-auth.js';
import { RelayHub, type RelaySocket } from '../src/relay-hub.js';
import { RelayRateLimiter } from '../src/relay-rate-limit.js';
import type { RelayWakeBus } from '../src/wake-bus.js';
import {
  createTestDevice,
  createTestEnvironment,
  makeDpopProof,
  signAccessToken,
  WakeRecorder,
  type TestEnvironment,
} from './test-support.js';

function envelopeBody(
  recipientRoutingId: Buffer,
  overrides: Record<string, unknown> = {},
) {
  return {
    id: randomUUID(),
    recipient_routing_id: recipientRoutingId.toString('base64url'),
    ciphertext: randomBytes(512).toString('base64url'),
    ttl_seconds: 3600,
    ...overrides,
  };
}

async function headers(
  env: TestEnvironment,
  device: Awaited<ReturnType<typeof createTestDevice>>,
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

class RecordingWakeBus implements RelayWakeBus {
  readonly routingIds: Buffer[] = [];

  constructor(private readonly hub: RelayHub) {}

  async publish(routingId: Buffer): Promise<void> {
    this.routingIds.push(Buffer.from(routingId));
    this.hub.publish(routingId);
  }
}

describe('relay API', () => {
  let env: TestEnvironment;
  let app: FastifyInstance;
  let wake: WakeRecorder;
  let hub: RelayHub;
  let wakeBus: RecordingWakeBus;
  let wsUrl: string;
  let deviceActive = true;

  beforeAll(async () => {
    env = await createTestEnvironment({
      isDeviceActive: async () => deviceActive,
    });
    wake = new WakeRecorder();
    hub = new RelayHub();
    wakeBus = new RecordingWakeBus(hub);
    const internalAuthenticator = new InternalAuthenticator({
      jwks: createLocalJWKSet({ keys: [env.signingPublicJwk] }),
      issuer: env.issuer,
      audience: `${env.audience}:internal`,
      replayStore: new SqlDpopReplayStore(env.sql),
    });
    app = buildApp({
      authenticator: env.authenticator,
      store: env.store,
      wakePublisher: wake,
      internalAuthenticator,
      hub,
      wakeBus,
      logger: false,
    });
    await app.ready();
    const address = await app.listen({ host: '127.0.0.1', port: 0 });
    wsUrl = `${String(address).replace(/^http/u, 'ws')}/v1/relay/ws`;
  });

  afterAll(async () => {
    await app.close();
    await env.close();
  });

  it('accepts an opaque envelope, delivers it, and deletes it after ack', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const body = envelopeBody(bob.routingId);
    const path = '/v1/relay/envelopes';

    const upload = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: body,
    });
    expect(upload.statusCode).toBe(201);
    expect(upload.json().envelope_id).toBe(body.id);

    const pull = await app.inject({
      method: 'GET',
      url: `${path}?limit=50`,
      headers: await headers(env, bob, 'GET', path),
    });
    expect(pull.statusCode).toBe(200);
    expect(pull.json().items).toHaveLength(1);
    expect(pull.json().items[0]).toMatchObject({
      id: body.id,
      ciphertext: body.ciphertext,
    });

    const ack = await app.inject({
      method: 'POST',
      url: `${path}/${body.id}/ack`,
      headers: await headers(env, bob, 'POST', `${path}/${body.id}/ack`),
    });
    expect(ack.statusCode).toBe(204);

    const secondPull = await app.inject({
      method: 'GET',
      url: `${path}?limit=50`,
      headers: await headers(env, bob, 'GET', path),
    });
    expect(secondPull.json().items).toHaveLength(0);
    expect(await env.store.countForRouting(bob.routingId)).toBe(0);
  });

  it('does not store a sender field or account foreign key', async () => {
    const columns = await env.db.query<{ column_name: string }>(
      `SELECT column_name
         FROM information_schema.columns
        WHERE table_name = 'offline_envelopes'
        ORDER BY ordinal_position`,
    );
    const names = columns.rows.map((row) => row.column_name);
    expect(names).toEqual([
      'id',
      'recipient_routing_id',
      'ciphertext',
      'size',
      'created_at',
      'expires_at',
      'ack_state',
    ]);
    expect(names).not.toContain('sender');
    expect(names).not.toContain('sender_account_id');
    expect(names).not.toContain('account_id');
  });

  it('rejects unknown fields such as sender', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const response = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: {
        ...envelopeBody(bob.routingId),
        sender: alice.accountId,
      },
    });
    expect(response.statusCode).toBe(400);
  });

  it('enforces the 7-day TTL ceiling', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const response = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: envelopeBody(bob.routingId, { ttl_seconds: 604801 }),
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'invalid_ttl' });

    const bad = randomUUID();
    await expect(
      env.db.query(
        `INSERT INTO offline_envelopes
           (id, recipient_routing_id, ciphertext, size, created_at, expires_at)
         VALUES ($1, $2, $3, 1, now(), now() + interval '8 days')`,
        [bad, bob.routingId, Buffer.from([1])],
      ),
    ).rejects.toThrow();
  });

  it('is idempotent for the same device and rejects a cross-device id collision', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const body = envelopeBody(bob.routingId);

    const first = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: body,
    });
    expect(first.statusCode).toBe(201);

    const second = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: body,
    });
    expect(second.statusCode).toBe(200);
    expect(second.json().envelope_id).toBe(body.id);

    const carol = await createTestDevice();
    const collision = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, carol, 'POST', path),
      payload: { ...body, recipient_routing_id: carol.routingId.toString('base64url') },
    });
    expect(collision.statusCode).toBe(409);
  });

  it('rejects missing, mismatched, and replayed DPoP proofs', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const body = envelopeBody(bob.routingId);

    const noProof = await app.inject({
      method: 'POST',
      url: path,
      headers: { authorization: `DPoP ${await signAccessToken(env, alice)}` },
      payload: body,
    });
    expect(noProof.statusCode).toBe(401);

    const validHeaders = await headers(env, alice, 'POST', path);
    const replay = await app.inject({
      method: 'POST',
      url: path,
      headers: validHeaders,
      payload: body,
    });
    expect(replay.statusCode).toBe(201);
    const replayed = await app.inject({
      method: 'POST',
      url: path,
      headers: validHeaders,
      payload: envelopeBody(bob.routingId),
    });
    expect(replayed.statusCode).toBe(401);

    const tokenA = await signAccessToken(env, alice);
    const tokenB = await signAccessToken(env, bob);
    const proofForB = await makeDpopProof({
      method: 'POST',
      htu: `${env.publicOrigin}${path}`,
      accessToken: tokenB,
      device: bob,
    });
    const mismatch = await app.inject({
      method: 'POST',
      url: path,
      headers: { authorization: `DPoP ${tokenA}`, dpop: proofForB },
      payload: body,
    });
    expect(mismatch.statusCode).toBe(401);

    const wrongUri = await makeDpopProof({
      method: 'POST',
      htu: `${env.publicOrigin}/v1/relay/other`,
      accessToken: tokenA,
      device: alice,
    });
    const wrongUriResponse = await app.inject({
      method: 'POST',
      url: path,
      headers: { authorization: `DPoP ${tokenA}`, dpop: wrongUri },
      payload: body,
    });
    expect(wrongUriResponse.statusCode).toBe(401);
  });

  it('rejects invalid ciphertext encoding and invalid envelope ids', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const badEncoding = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: envelopeBody(bob.routingId, { ciphertext: 'not*base64' }),
    });
    expect(badEncoding.statusCode).toBe(400);

    const badId = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: envelopeBody(bob.routingId, { id: 'not-a-uuid' }),
    });
    expect(badId.statusCode).toBe(400);
  });

  it('does not delete a queue when another device acks it', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const mallory = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const body = envelopeBody(bob.routingId);

    await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: body,
    });

    const wrongAck = await app.inject({
      method: 'POST',
      url: `${path}/${body.id}/ack`,
      headers: await headers(env, mallory, 'POST', `${path}/${body.id}/ack`),
    });
    expect(wrongAck.statusCode).toBe(204);
    expect(await env.store.countForRouting(bob.routingId)).toBe(1);
  });

  it('accepts an internal federation enqueue with the relay.enqueue scope only', async () => {
    const bob = await createTestDevice();
    const body = envelopeBody(bob.routingId);
    const token = await new SignJWT({ scope: 'relay.enqueue' })
      .setProtectedHeader({
        alg: 'ES256',
        typ: 'internal+jwt',
        kid: 'test-signing-key',
      })
      .setIssuer(env.issuer)
      .setAudience(`${env.audience}:internal`)
      .setIssuedAt()
      .setExpirationTime('60s')
      .setJti(`internal-${randomUUID()}`)
      .sign(env.signingPrivateKey);
    const response = await app.inject({
      method: 'POST',
      url: '/internal/relay/envelopes',
      headers: { authorization: `Internal ${token}` },
      payload: body,
    });
    expect(response.statusCode).toBe(201);
    expect(response.json().envelope_id).toBe(body.id);
    expect(await env.store.countForRouting(bob.routingId)).toBe(1);
    const replay = await app.inject({
      method: 'POST',
      url: '/internal/relay/envelopes',
      headers: { authorization: `Internal ${token}` },
      payload: body,
    });
    expect(replay.statusCode).toBe(401);

    const wrongScope = await new SignJWT({ scope: 'relay.drain' })
      .setProtectedHeader({
        alg: 'ES256',
        typ: 'internal+jwt',
        kid: 'test-signing-key',
      })
      .setIssuer(env.issuer)
      .setAudience(`${env.audience}:internal`)
      .setIssuedAt()
      .setExpirationTime('60s')
      .setJti(`internal-${randomUUID()}`)
      .sign(env.signingPrivateKey);
    const denied = await app.inject({
      method: 'POST',
      url: '/internal/relay/envelopes',
      headers: { authorization: `Internal ${wrongScope}` },
      payload: body,
    });
    expect(denied.statusCode).toBe(401);
  });

  it('drains envelopes by routing id with a short-lived internal JWT and rejects replay', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const body = envelopeBody(bob.routingId);
    const upload = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: body,
    });
    expect(upload.statusCode).toBe(201);
    const token = await new SignJWT({ scope: 'relay.drain' })
      .setProtectedHeader({
        alg: 'ES256',
        typ: 'internal+jwt',
        kid: 'test-signing-key',
      })
      .setIssuer(env.issuer)
      .setAudience(`${env.audience}:internal`)
      .setIssuedAt()
      .setExpirationTime('60s')
      .setJti(`internal-${randomUUID()}`)
      .sign(env.signingPrivateKey);
    const response = await app.inject({
      method: 'POST',
      url: '/internal/relay/drain',
      headers: { authorization: `Internal ${token}` },
      payload: {
        routing_ids: [bob.routingId.toString('base64url')],
        reason: 'device.revoke',
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ removed: 1 });
    expect(await env.store.countForRouting(bob.routingId)).toBe(0);

    const replay = await app.inject({
      method: 'POST',
      url: '/internal/relay/drain',
      headers: { authorization: `Internal ${token}` },
      payload: {
        routing_ids: [bob.routingId.toString('base64url')],
        reason: 'device.revoke',
      },
    });
    expect(replay.statusCode).toBe(401);

    const missing = await app.inject({
      method: 'POST',
      url: '/internal/relay/drain',
      payload: {
        routing_ids: [bob.routingId.toString('base64url')],
        reason: 'device.revoke',
      },
    });
    expect(missing.statusCode).toBe(401);

    const uploadAgain = await app.inject({
      method: 'POST',
      url: '/v1/relay/envelopes',
      headers: await headers(env, alice, 'POST', '/v1/relay/envelopes'),
      payload: envelopeBody(bob.routingId),
    });
    expect(uploadAgain.statusCode).toBe(201);
    const resetToken = await new SignJWT({ scope: 'relay.drain' })
      .setProtectedHeader({
        alg: 'ES256',
        typ: 'internal+jwt',
        kid: 'test-signing-key',
      })
      .setIssuer(env.issuer)
      .setAudience(`${env.audience}:internal`)
      .setIssuedAt()
      .setExpirationTime('60s')
      .setJti(`internal-${randomUUID()}`)
      .sign(env.signingPrivateKey);
    const resetDrain = await app.inject({
      method: 'POST',
      url: '/internal/relay/drain',
      headers: { authorization: `Internal ${resetToken}` },
      payload: {
        routing_ids: [bob.routingId.toString('base64url')],
        reason: 'recovery.reset',
      },
    });
    expect(resetDrain.statusCode).toBe(200);
    expect(resetDrain.json()).toEqual({ removed: 1 });
  });

  it('notifies an authenticated WebSocket with a generic wake and no ciphertext', async () => {
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/ws';
    const ws = new WebSocket(wsUrl, {
      headers: await headers(env, bob, 'GET', path),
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
      const upload = await app.inject({
        method: 'POST',
        url: '/v1/relay/envelopes',
        headers: await headers(env, alice, 'POST', '/v1/relay/envelopes'),
        payload: envelopeBody(bob.routingId),
      });
      expect(upload.statusCode).toBe(201);
      const wakeMessage = JSON.parse(await wakeFrame) as Record<string, unknown>;
      expect(wakeMessage).toEqual({ type: 'wake' });
      expect(JSON.stringify(wakeMessage)).not.toContain('ciphertext');
    } finally {
      ws.close();
    }
  });

  it('records only a generic wake, never a sender or payload', async () => {
    const before = wake.routingIds.length;
    const beforeBus = wakeBus.routingIds.length;
    const alice = await createTestDevice();
    const bob = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const response = await app.inject({
      method: 'POST',
      url: path,
      headers: await headers(env, alice, 'POST', path),
      payload: envelopeBody(bob.routingId),
    });
    expect(response.statusCode).toBe(201);
    await new Promise((resolve) => setImmediate(resolve));
    expect(wake.routingIds.length).toBe(before + 1);
    expect(wake.routingIds.at(-1)?.equals(bob.routingId)).toBe(true);
    expect(wakeBus.routingIds.length).toBe(beforeBus + 1);
    expect(wakeBus.routingIds.at(-1)?.equals(bob.routingId)).toBe(true);
  });

  it('rejects an access token when device-status introspection reports revocation', async () => {
    const device = await createTestDevice();
    const path = '/v1/relay/envelopes';
    const requestHeaders = await headers(env, device, 'GET', path);
    const active = await app.inject({ method: 'GET', url: path, headers: requestHeaders });
    expect(active.statusCode).toBe(200);
    deviceActive = false;
    try {
      const revoked = await app.inject({
        method: 'GET',
        url: path,
        headers: await headers(env, device, 'GET', path),
      });
      expect(revoked.statusCode).toBe(401);
    } finally {
      deviceActive = true;
    }
  });

  it('closes wake sockets for revoked routing ids', async () => {
    const routingId = randomBytes(16);
    let closedCode: number | undefined;
    let closedReason: string | undefined;
    const socket: RelaySocket = {
      readyState: 1,
      send: () => undefined,
      close: (code?: number, reason?: string) => {
        closedCode = code;
        closedReason = reason;
      },
      on: () => undefined,
    };
    const localHub = new RelayHub();
    localHub.subscribe(routingId, socket);
    expect(localHub.connectionCount()).toBe(1);
    expect(localHub.closeRoutingIds([routingId])).toBe(1);
    expect(localHub.connectionCount()).toBe(0);
    expect(closedCode).toBe(1008);
    expect(closedReason).toBe('device revoked');
  });

  it('enforces a per-routing storage quota while keeping idempotent retry', async () => {
    const store = new EnvelopeStore(env.sql, { maxEnvelopesPerRouting: 1 });
    const bob = await createTestDevice();
    const firstId = randomUUID();
    const first = {
      id: firstId,
      recipientRoutingId: bob.routingId,
      ciphertext: randomBytes(64),
      ttlSeconds: 3600,
    };
    const inserted = await store.insertEnvelope(first);
    expect(inserted.inserted).toBe(true);

    await expect(
      store.insertEnvelope({
        ...first,
        id: randomUUID(),
        ciphertext: randomBytes(64),
      }),
    ).rejects.toBeInstanceOf(EnvelopeQuotaError);
    const duplicate = await store.insertEnvelope(first);
    expect(duplicate.inserted).toBe(false);
    expect(duplicate.id).toBe(firstId);
  });

  it('enforces per-device fixed-window relay rate limits without storing raw identifiers', async () => {
    const limiter = new RelayRateLimiter(env.sql);
    const start = new Date('2030-01-01T00:00:00.000Z');
    const device = 'device-rate-limit-test';
    expect((await limiter.consume('upload', device, 2, 60, start)).allowed).toBe(true);
    expect((await limiter.consume('upload', device, 2, 60, start)).allowed).toBe(true);
    const denied = await limiter.consume('upload', device, 2, 60, start);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterSeconds).toBeGreaterThan(0);
    const nextWindow = new Date(start.getTime() + 61_000);
    expect((await limiter.consume('upload', device, 2, 60, nextWindow)).allowed).toBe(true);
    const rows = await env.sql.query<{ bucket: string }>(
      `SELECT bucket FROM relay_rate_limits`,
    );
    expect(rows.rows.some((row) => row.bucket.includes(device))).toBe(false);
  });
});
