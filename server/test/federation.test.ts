import { describe, expect, it } from 'vitest';
import { FederationService, federationMetadata } from '../src/federation/service.js';
import { createIdentityEnv } from './identity-support.js';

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
