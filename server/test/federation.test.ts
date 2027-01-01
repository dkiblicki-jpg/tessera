import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { FederationService, federationMetadata } from '../src/federation/service.js';
import { createIdentityEnv } from './identity-support.js';
import { signedFederationResponse } from './federation-test-support.js';

describe('FederationService discovery allowlist', () => {
  it('discovers, allows, lists and removes a peer', async () => {
    const env = await createIdentityEnv();
    try {
      const serverKeys = await env.keys.jwks();
      const metadata = federationMetadata(
        'partner.example',
        'https://partner.example/_federation/v1',
        serverKeys,
      );
      const urls: string[] = [];
      const federation = new FederationService({
        sql: env.sql,
        fetchImpl: async (input) => {
          urls.push(String(input));
          return new Response(JSON.stringify(metadata), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        },
      });

      const peer = await federation.addPeer('Partner.Example');
      expect(peer.domain).toBe('partner.example');
      expect(peer.endpoint).toBe('https://partner.example/_federation/v1');
      expect(peer.allowed).toBe(true);
      expect(urls).toEqual([
        'https://partner.example/.well-known/tessera-federation.json',
      ]);
      expect(await federation.listPeers()).toHaveLength(1);

      await federation.removePeer('partner.example');
      expect(await federation.listPeers()).toHaveLength(0);
    } finally {
      await env.close();
    }
  });

  it('signs an allowlisted resolve request and rejects replay', async () => {
    const env = await createIdentityEnv();
    try {
      const serverKeys = await env.keys.jwks();
      const metadataFor = (domain: string) =>
        federationMetadata(domain, `https://${domain}/_federation/v1`, serverKeys);
      let capturedAuthorization = '';
      const federation = new FederationService({
        sql: env.sql,
        keys: env.keys,
        ownDomain: 'sender.example',
        now: () => env.clock.now,
        fetchImpl: async (input, init) => {
          const url = String(input);
          if (url.endsWith('/.well-known/tessera-federation.json')) {
            const domain = new URL(url).hostname;
            return new Response(JSON.stringify(metadataFor(domain)), { status: 200 });
          }
          capturedAuthorization = new Headers(init?.headers).get('authorization') ?? '';
          const responseBody = {
            address: 'alice@partner.example',
            domain: 'partner.example',
            localpart: 'alice',
            account_id: 'acc-1',
            status: 'active',
          };
          return new Response(JSON.stringify(responseBody), {
            status: 200,
            headers: await signedFederationResponse(
              env,
              'partner.example',
              capturedAuthorization,
              new URL(url).pathname,
              responseBody,
            ),
          });
        },
      });
      await federation.addPeer('partner.example');
      await federation.addPeer('sender.example');
      const resolved = await federation.resolvePeer('partner.example', 'alice');
      expect(resolved.account_id).toBe('acc-1');
      expect(capturedAuthorization).toMatch(/^Federation /);

      await expect(
        federation.verifyIncoming(
          capturedAuthorization,
          'POST',
          '/_federation/v1/resolve',
          { localpart: 'alice' },
        ),
      ).resolves.toMatchObject({ sender: 'sender.example' });
      await expect(
        federation.verifyIncoming(
          capturedAuthorization,
          'POST',
          '/_federation/v1/resolve',
          { localpart: 'alice' },
        ),
      ).rejects.toThrow('federation_replay');
    } finally {
      await env.close();
    }
  });

  it('submits a signed envelope to an allowlisted peer', async () => {
    const env = await createIdentityEnv();
    try {
      const serverKeys = await env.keys.jwks();
      const metadata = federationMetadata(
        'partner.example',
        'https://partner.example/_federation/v1',
        serverKeys,
      );
      let capturedAuthorization = '';
      let capturedBody = '';
      const federation = new FederationService({
        sql: env.sql,
        keys: env.keys,
        ownDomain: 'sender.example',
        now: () => env.clock.now,
        fetchImpl: async (input, init) => {
          const url = String(input);
          if (url.endsWith('/.well-known/tessera-federation.json')) {
            return new Response(JSON.stringify(metadata), { status: 200 });
          }
          capturedAuthorization = new Headers(init?.headers).get('authorization') ?? '';
          capturedBody = String(init?.body ?? '');
          const responseBody = {
            envelope_id: '11111111-1111-4111-8111-111111111111',
            created_at: env.clock.now.toISOString(),
            expires_at: env.clock.now.toISOString(),
          };
          return new Response(JSON.stringify(responseBody), {
            status: 201,
            headers: await signedFederationResponse(
              env,
              'partner.example',
              capturedAuthorization,
              new URL(url).pathname,
              responseBody,
            ),
          });
        },
      });
      await federation.addPeer('partner.example');
      const envelope = {
        id: randomUUID(),
        recipient_routing_id: 'AAAAAAAAAAAAAAAAAAAAAA',
        ciphertext: 'AQID',
        ttl_seconds: 600,
      };
      const result = await federation.submitEnvelope('partner.example', envelope);
      expect(result.envelope_id).toBe('11111111-1111-4111-8111-111111111111');
      expect(capturedAuthorization).toMatch(/^Federation /);
      expect(JSON.parse(capturedBody)).toEqual(envelope);
    } finally {
      await env.close();
    }
  });

  it('rejects invalid domains and mismatched metadata', async () => {
    const env = await createIdentityEnv();
    try {
      const federation = new FederationService({
        sql: env.sql,
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              version: 'tessera-federation/1',
              domain: 'other.example',
              endpoint: 'https://other.example/_federation/v1',
              server_keys: { keys: [] },
            }),
            { status: 200 },
          ),
      });
      await expect(federation.addPeer('not a domain')).rejects.toThrow(
        'federation_domain_invalid',
      );
      await expect(federation.addPeer('partner.example')).rejects.toThrow(
        'federation_domain_mismatch',
      );
    } finally {
      await env.close();
    }
  });
});
