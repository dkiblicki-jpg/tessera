import type { FastifyInstance } from 'fastify';
import { createLocalJWKSet } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DeviceAuthenticator } from '../src/auth.js';
import { registerFederationRoutes } from '../src/federation/http.js';
import { FederationService } from '../src/federation/service.js';
import { buildAuthApp } from '../src/identity/http.js';
import type { RelayEnvelopeInput } from '../src/identity/relay-enqueuer.js';
import {
  accessHeaders,
  createIdentityEnv,
  registerAccount,
} from './identity-support.js';

describe('two-server federation delivery', () => {
  let envA: Awaited<ReturnType<typeof createIdentityEnv>>;
  let envB: Awaited<ReturnType<typeof createIdentityEnv>>;
  let appA: FastifyInstance;
  let appB: FastifyInstance;
  let alice: Awaited<ReturnType<typeof registerAccount>>;
  let bob: Awaited<ReturnType<typeof registerAccount>>;
  let bobRoutingId: string;
  let delivered: RelayEnvelopeInput[];

  beforeAll(async () => {
    envA = await createIdentityEnv({
      rpId: 'a.test',
      expectedOrigin: 'https://a.test',
      publicOrigin: 'https://a.test',
      issuer: 'https://a.test',
    });
    envB = await createIdentityEnv({
      rpId: 'b.test',
      expectedOrigin: 'https://b.test',
      publicOrigin: 'https://b.test',
      issuer: 'https://b.test',
    });
    alice = await registerAccount(envA, '+14155550131');
    bob = await registerAccount(envB, '+14155550132');
    await envA.sql.query(`UPDATE accounts SET localpart = 'alice' WHERE id = $1`, [
      alice.accountId,
    ]);
    await envB.sql.query(`UPDATE accounts SET localpart = 'bob' WHERE id = $1`, [
      bob.accountId,
    ]);
    const routing = await envB.sql.query<{ routing_id: Uint8Array }>(
      `SELECT routing_id FROM devices WHERE account_id = $1`,
      [bob.accountId],
    );
    bobRoutingId = Buffer.from(routing.rows[0]?.routing_id ?? []).toString('base64url');
    delivered = [];

    const authenticatorA = new DeviceAuthenticator({
      jwks: createLocalJWKSet(await envA.keys.jwks()),
      issuer: envA.config.issuer,
      audience: envA.config.audience,
      publicOrigin: envA.config.publicOrigin,
      replayStore: envA.replay,
      now: () => envA.clock.now,
    });
    const authenticatorB = new DeviceAuthenticator({
      jwks: createLocalJWKSet(await envB.keys.jwks()),
      issuer: envB.config.issuer,
      audience: envB.config.audience,
      publicOrigin: envB.config.publicOrigin,
      replayStore: envB.replay,
      now: () => envB.clock.now,
    });

    let targetA: FastifyInstance | undefined;
    let targetB: FastifyInstance | undefined;
    const bridge = async (
      input: string | URL | Request,
      init?: RequestInit,
    ): Promise<Response> => {
      const url = new URL(String(input));
      const target = url.hostname === 'a.test' ? targetA : url.hostname === 'b.test' ? targetB : undefined;
      if (target === undefined) throw new Error(`unexpected federation host ${url.hostname}`);
      const headers = Object.fromEntries(new Headers(init?.headers).entries());
      const body = init?.body === undefined ? undefined : String(init.body);
      const response = await target.inject({
        method: init?.method ?? 'GET',
        url: `${url.pathname}${url.search}`,
        headers,
        ...(body === undefined ? {} : { payload: body }),
      });
      return new Response(response.body, {
        status: response.statusCode,
        headers: response.headers as Record<string, string>,
      });
    };

    const federationA = new FederationService({
      sql: envA.sql,
      keys: envA.keys,
      ownDomain: 'a.test',
      fetchImpl: bridge,
      now: () => envA.clock.now,
    });
    const federationB = new FederationService({
      sql: envB.sql,
      keys: envB.keys,
      ownDomain: 'b.test',
      fetchImpl: bridge,
      now: () => envB.clock.now,
    });
    const relayEnqueue = {
      async enqueue(input: RelayEnvelopeInput) {
        delivered.push(input);
        return {
          status: 201,
          envelope_id: input.id,
          created_at: envB.clock.now.toISOString(),
          expires_at: envB.clock.now.toISOString(),
        };
      },
    };

    appA = buildAuthApp({
      service: envA.service,
      authenticator: authenticatorA,
      keys: envA.keys,
      config: envA.config,
      federation: federationA,
      logger: false,
    });
    registerFederationRoutes(appA, {
      federation: federationA,
      identity: envA.service,
      relayEnqueuer: relayEnqueue,
    });
    appB = buildAuthApp({
      service: envB.service,
      authenticator: authenticatorB,
      keys: envB.keys,
      config: envB.config,
      federation: federationB,
      logger: false,
    });
    registerFederationRoutes(appB, {
      federation: federationB,
      identity: envB.service,
      relayEnqueuer: relayEnqueue,
    });
    await appA.ready();
    await appB.ready();
    targetA = appA;
    targetB = appB;
    await federationA.addPeer('b.test');
    await federationB.addPeer('a.test');
  });

  afterAll(async () => {
    await appA.close();
    await appB.close();
    await envA.close();
    await envB.close();
  });

  it('resolves remote prekeys and delivers a signed envelope', async () => {
    const prekeyPath = '/v1/federation/prekeys?address=bob%40b.test';
    const prekeyHeaders = await accessHeaders(
      envA,
      alice.device,
      'GET',
      '/v1/federation/prekeys',
      alice.tokens.access_token,
    );
    const prekeys = await appA.inject({
      method: 'GET',
      url: prekeyPath,
      headers: prekeyHeaders,
    });
    expect(prekeys.statusCode).toBe(200);
    expect(prekeys.json()).toMatchObject({
      address: 'bob@b.test',
      devices: [
        {
          bundle: {
            device_id: expect.any(Number),
          },
        },
      ],
    });

    const envelopePath = '/v1/federation/envelopes';
    const headers = await accessHeaders(
      envA,
      alice.device,
      'POST',
      envelopePath,
      alice.tokens.access_token,
    );
    const response = await appA.inject({
      method: 'POST',
      url: envelopePath,
      headers,
      payload: {
        recipient_address: 'bob@b.test',
        id: '11111111-1111-4111-8111-111111111111',
        recipient_routing_id: bobRoutingId,
        ciphertext: 'AQID',
        ttl_seconds: 600,
      },
    });
    expect(response.statusCode).toBe(201);
    expect(delivered).toHaveLength(1);
    expect(delivered[0]).toMatchObject({
      id: '11111111-1111-4111-8111-111111111111',
      recipient_routing_id: bobRoutingId,
      ciphertext: 'AQID',
    });
  });
});
