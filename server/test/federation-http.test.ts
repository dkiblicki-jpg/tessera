import { randomUUID } from 'node:crypto';
import { createLocalJWKSet } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DeviceAuthenticator } from '../src/auth.js';
import type { RelayEnvelopeInput } from '../src/identity/relay-enqueuer.js';
import { registerFederationRoutes } from '../src/federation/http.js';
import { FederationService, federationMetadata } from '../src/federation/service.js';
import { buildAuthApp } from '../src/identity/http.js';
import { sha256 } from '../src/identity/util.js';
import {
  accessHeaders,
  createIdentityEnv,
  registerAccount,
} from './identity-support.js';
import { signedFederationResponse } from './federation-test-support.js';

describe('federation resolve HTTP API', () => {
  let env: Awaited<ReturnType<typeof createIdentityEnv>>;
  let app: ReturnType<typeof buildAuthApp>;
  let delivered: RelayEnvelopeInput[];
  let bobRoutingId: string;
  let bobDeviceUuid: string;
  let bob: Awaited<ReturnType<typeof registerAccount>>;

  beforeAll(async () => {
    env = await createIdentityEnv();
    bob = await registerAccount(env, '+14155550199');
    await env.sql.query(`UPDATE accounts SET localpart = 'bob' WHERE id = $1`, [
      bob.accountId,
    ]);
    const routingRows = await env.sql.query<{
      id: string;
      routing_id: Uint8Array;
    }>(
      `SELECT id, routing_id FROM devices WHERE account_id = $1`,
      [bob.accountId],
    );
    bobDeviceUuid = routingRows.rows[0]?.id ?? '';
    bobRoutingId = Buffer.from(routingRows.rows[0]?.routing_id ?? []).toString(
      'base64url',
    );
    delivered = [];
    const invite = await env.service.createInvite('alice', env.clock.now);
    await env.service.redeemInvite(invite.code, env.clock.now);

    const federation = new FederationService({
      sql: env.sql,
      keys: env.keys,
      ownDomain: 'auth.test',
      fetchImpl: async (input, init) => {
        const url = String(input);
        if (url.endsWith('/.well-known/tessera-federation.json')) {
          const domain = new URL(url).hostname;
          return new Response(
            JSON.stringify(
              federationMetadata(
                domain,
                `https://${domain}/_federation/v1`,
                await env.keys.jwks(),
              ),
            ),
            { status: 200 },
          );
        }
        const authorization =
          new Headers(init?.headers).get('authorization') ?? undefined;
        const respond = async (status: number, body: unknown) =>
          new Response(JSON.stringify(body), {
            status,
            headers: await signedFederationResponse(
              env,
              'partner.example',
              authorization,
              new URL(url).pathname,
              body,
            ),
          });
        if (url.endsWith('/prekeys')) {
          return respond(200, {
            address: 'bob@partner.example',
            domain: 'partner.example',
            localpart: 'bob',
            account_id: 'remote-account',
            devices: [
              {
                device_uuid: 'remote-device',
                routing_id: 'AAAAAAAAAAAAAAAAAAAAAA',
                bundle: { identity_key: 'remote-key' },
              },
            ],
          });
        }
        if (url.endsWith('/identity')) {
          return respond(200, {
            account_id: 'remote-account',
            device_uuid: '22222222-2222-4222-8222-222222222222',
            routing_id: 'AAAAAAAAAAAAAAAAAAAAAA',
            signal_device_id: 4,
            identity_key: 'remote-identity',
          });
        }
        if (url.endsWith('/envelopes')) {
          return respond(201, {
            envelope_id: '11111111-1111-4111-8111-111111111111',
            created_at: env.clock.now.toISOString(),
            expires_at: env.clock.now.toISOString(),
          });
        }
        return new Response('{}', { status: 404 });
      },
      now: () => env.clock.now,
    });
    await federation.addPeer('sender.example');
    await federation.addPeer('partner.example');
    const authenticator = new DeviceAuthenticator({
      jwks: createLocalJWKSet(await env.keys.jwks()),
      issuer: env.config.issuer,
      audience: env.config.audience,
      publicOrigin: env.config.publicOrigin,
      replayStore: env.replay,
      now: () => env.clock.now,
    });
    app = buildAuthApp({
      service: env.service,
      authenticator,
      keys: env.keys,
      config: env.config,
      federation,
      logger: false,
    });
    registerFederationRoutes(app, {
      federation,
      identity: env.service,
      relayEnqueuer: {
        async enqueue(input) {
          delivered.push(input);
          return {
            status: 201,
            envelope_id: input.id,
            created_at: env.clock.now.toISOString(),
            expires_at: env.clock.now.toISOString(),
          };
        },
      },
    });
    await app.ready();
  });

  afterAll(async () => {
    await app.close();
    await env.close();
  });

  async function signedPost(path: string, body: Record<string, unknown>) {
    const iat = Math.floor(env.clock.now.getTime() / 1000);
    const jti = randomUUID();
    const token = await env.keys.signJwt({
      protectedHeader: { typ: 'federation+jwt' },
      payload: {
        iss: 'sender.example',
        sub: 'sender.example',
        aud: 'tessera-federation',
        iat,
        exp: iat + 60,
        jti,
        method: 'POST',
        path,
        body_sha256: sha256(Buffer.from(JSON.stringify(body), 'utf8')).toString('base64url'),
      },
    });
    return app.inject({
      method: 'POST',
      url: path,
      headers: { authorization: `Federation ${token}` },
      payload: body,
    });
  }

  function signedRequest(localpart: string) {
    return signedPost('/_federation/v1/resolve', { localpart });
  }

  it('resolves an allowlisted peer address', async () => {
    const response = await signedRequest('alice');
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      address: 'alice@auth.test',
      domain: 'auth.test',
      localpart: 'alice',
      status: 'pending',
    });
    expect(response.json().account_id).toBeTypeOf('string');
  });

  it('returns active device prekey bundles for an allowlisted peer', async () => {
    const response = await signedPost('/_federation/v1/prekeys', {
      localpart: 'bob',
    });
    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body).toMatchObject({
      address: 'bob@auth.test',
      domain: 'auth.test',
      localpart: 'bob',
    });
    expect(body.devices).toHaveLength(1);
    expect(body.devices[0].routing_id).toBeTypeOf('string');
    expect(body.devices[0].bundle.identity_key).toBeTypeOf('string');
    expect(body.devices[0].bundle.signed_prekey.id).toBeTypeOf('number');
    expect(body.devices[0].bundle.one_time_prekey).not.toBeNull();
  });

  it('returns the local device own address', async () => {
    const path = '/v1/account/address';
    const headers = await accessHeaders(
      env,
      bob.device,
      'GET',
      path,
      bob.tokens.access_token,
    );
    const response = await app.inject({ method: 'GET', url: path, headers });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      address: 'bob@auth.test',
      localpart: 'bob',
      domain: 'auth.test',
    });
  });

  it('resolves a remote device identity for an authenticated local device', async () => {
    const path =
      '/v1/federation/identity?address=bob%40partner.example&device=22222222-2222-4222-8222-222222222222';
    const headers = await accessHeaders(
      env,
      bob.device,
      'GET',
      '/v1/federation/identity',
      bob.tokens.access_token,
    );
    const response = await app.inject({ method: 'GET', url: path, headers });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      account_id: 'remote-account',
      device_uuid: '22222222-2222-4222-8222-222222222222',
      identity_key: 'remote-identity',
    });
  });

  it('looks up a local device identity through the federation endpoint', async () => {
    const response = await signedPost('/_federation/v1/identity', {
      localpart: 'bob',
      device_uuid: bobDeviceUuid,
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      account_id: bob.accountId,
      device_uuid: bobDeviceUuid,
      routing_id: bobRoutingId,
      identity_key: expect.any(String),
    });
  });

  it('exposes remote prekey lookup to an authenticated local device', async () => {
    const path = '/v1/federation/prekeys?address=bob%40partner.example';
    const headers = await accessHeaders(
      env,
      bob.device,
      'GET',
      '/v1/federation/prekeys',
      bob.tokens.access_token,
    );
    const response = await app.inject({ method: 'GET', url: path, headers });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      address: 'bob@partner.example',
      devices: [{ device_uuid: 'remote-device' }],
    });
  });

  it('accepts a remote envelope from an authenticated local device', async () => {
    const path = '/v1/federation/envelopes';
    const headers = await accessHeaders(
      env,
      bob.device,
      'POST',
      path,
      bob.tokens.access_token,
    );
    const response = await app.inject({
      method: 'POST',
      url: path,
      headers,
      payload: {
        recipient_address: 'bob@partner.example',
        id: randomUUID(),
        recipient_routing_id: bobRoutingId,
        ciphertext: 'AQID',
        ttl_seconds: 600,
      },
    });
    expect(response.statusCode).toBe(201);
    expect(response.json().envelope_id).toBe(
      '11111111-1111-4111-8111-111111111111',
    );
  });

  it('delivers a signed envelope to an active local device', async () => {
    const response = await signedPost('/_federation/v1/envelopes', {
      id: randomUUID(),
      recipient_routing_id: bobRoutingId,
      ciphertext: 'AQID',
      ttl_seconds: 600,
    });
    expect(response.statusCode).toBe(201);
    expect(delivered).toHaveLength(1);
    expect(delivered[0]?.recipient_routing_id).toBe(bobRoutingId);
  });

  it('rejects a reused signed request and an unknown address', async () => {
    const first = await signedRequest('unknown');
    expect(first.statusCode).toBe(404);

    const now = Math.floor(env.clock.now.getTime() / 1000);
    const body = { localpart: 'alice' };
    const jti = randomUUID();
    const token = await env.keys.signJwt({
      protectedHeader: { typ: 'federation+jwt' },
      payload: {
        iss: 'sender.example',
        sub: 'sender.example',
        aud: 'tessera-federation',
        iat: now,
        exp: now + 60,
        jti,
        method: 'POST',
        path: '/_federation/v1/resolve',
        body_sha256: sha256(Buffer.from(JSON.stringify(body), 'utf8')).toString('base64url'),
      },
    });
    const request = () =>
      app.inject({
        method: 'POST',
        url: '/_federation/v1/resolve',
        headers: { authorization: `Federation ${token}` },
        payload: body,
      });
    expect((await request()).statusCode).toBe(200);
    expect((await request()).statusCode).toBe(401);
  });
});
