import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { sha256 } from '../src/identity/util.js';
import type { IdentityEnv } from './identity-support.js';

/**
 * Produces a peer-signed federation response header for tests that mock the
 * remote HTTP endpoint instead of running a second auth app.
 */
export async function signedFederationResponse(
  env: IdentityEnv,
  peerDomain: string,
  authorization: string | undefined,
  path: string,
  body: unknown,
): Promise<Record<string, string>> {
  const token = authorization?.replace(/^Federation /u, '');
  if (token === undefined) throw new Error('missing federation authorization');
  const claims = decodeJwt(token);
  const now = Math.floor(env.clock.now.getTime() / 1000);
  const responseToken = await env.keys.signJwt({
    protectedHeader: { typ: 'federation-response+jwt' },
    payload: {
      iss: peerDomain,
      aud: 'tessera-federation-response',
      iat: now,
      exp: now + 60,
      jti: randomUUID(),
      request_jti: String(claims.jti),
      path,
      body_sha256: sha256(
        Buffer.from(JSON.stringify(body), 'utf8'),
      ).toString('base64url'),
    },
  });
  return { 'x-tessera-federation-response': responseToken };
}
