import { PGlite } from '@electric-sql/pglite';
import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair, createLocalJWKSet, importJWK } from 'jose';
import type { JWK } from 'jose';

type KeyLike = Awaited<ReturnType<typeof importJWK>>;
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { DeviceAuthenticator, SqlDpopReplayStore } from '../src/auth.js';
import { EnvelopeStore } from '../src/envelope-store.js';
import type { Sql } from '../src/sql.js';
import type { WakePublisher } from '../src/wake.js';

export interface TestEnvironment {
  db: PGlite;
  sql: Sql;
  store: EnvelopeStore;
  authenticator: DeviceAuthenticator;
  publicOrigin: string;
  issuer: string;
  audience: string;
  signingPrivateKey: KeyLike;
  signingPublicJwk: JWK;
  close(): Promise<void>;
}

export interface TestDevice {
  accountId: string;
  deviceId: string;
  routingId: Buffer;
  privateKey: KeyLike;
  publicJwk: JWK;
  jwkThumbprint: string;
}

export class WakeRecorder implements WakePublisher {
  readonly routingIds: Buffer[] = [];
  async wake(routingId: Buffer): Promise<void> {
    this.routingIds.push(Buffer.from(routingId));
  }
}

export async function createTestEnvironment(options?: {
  isDeviceActive?: (deviceId: string) => Promise<boolean>;
  maxEnvelopesPerRouting?: number;
  maxBytesPerRouting?: number;
}): Promise<TestEnvironment> {
  const db = new PGlite();
  await db.waitReady;
  for (const migration of [
    new URL('../migrations/relay/001_relay.sql', import.meta.url),
    new URL('../migrations/relay/002_rate_limits.sql', import.meta.url),
  ]) {
    await db.exec(await readFile(fileURLToPath(migration), 'utf8'));
  }

  const makeSql = (executor: Pick<PGlite, 'query'>): Sql => ({
    async query<T extends Record<string, unknown>>(
      text: string,
      params: readonly unknown[] = [],
    ) {
      const result = await executor.query<T>(text, params as unknown[]);
      return { rows: result.rows };
    },
    async transaction<T>(fn: (tx: Sql) => Promise<T>): Promise<T> {
      return db.transaction(async (tx) => fn(makeSql(tx)));
    },
  });
  const sql = makeSql(db);

  const signing = await generateKeyPair('ES256', { extractable: true });
  const signingPublic = await exportJWK(signing.publicKey);
  signingPublic.kid = 'test-signing-key';
  signingPublic.alg = 'ES256';
  signingPublic.use = 'sig';

  const issuer = 'https://auth.test';
  const audience = 'tessera-relay';
  const publicOrigin = 'https://relay.test';
  const replayStore = new SqlDpopReplayStore(sql);
  const authenticator = new DeviceAuthenticator({
    jwks: createLocalJWKSet({ keys: [signingPublic] }),
    issuer,
    audience,
    publicOrigin,
    replayStore,
    ...(options?.isDeviceActive === undefined
      ? {}
      : { isDeviceActive: options.isDeviceActive }),
  });

  return {
    db,
    sql,
    store: new EnvelopeStore(sql, {
      ...(options?.maxEnvelopesPerRouting !== undefined
        ? { maxEnvelopesPerRouting: options.maxEnvelopesPerRouting }
        : {}),
      ...(options?.maxBytesPerRouting !== undefined
        ? { maxBytesPerRouting: options.maxBytesPerRouting }
        : {}),
    }),
    authenticator,
    publicOrigin,
    issuer,
    audience,
    signingPrivateKey: signing.privateKey,
    signingPublicJwk: signingPublic,
    async close() {
      await db.close();
    },
  };
}

export async function createTestDevice(): Promise<TestDevice> {
  const dpop = await generateKeyPair('ES256', { extractable: true });
  const publicJwk = await exportJWK(dpop.publicKey);
  publicJwk.alg = 'ES256';
  publicJwk.use = 'sig';
  return {
    accountId: randomUUID(),
    deviceId: randomUUID(),
    routingId: randomBytes(16),
    privateKey: dpop.privateKey,
    publicJwk,
    jwkThumbprint: await calculateJwkThumbprint(publicJwk, 'sha256'),
  };
}

export async function signAccessToken(
  env: TestEnvironment & { signingPrivateKey: KeyLike },
  device: TestDevice,
  overrides: { scope?: string; audience?: string; issuer?: string } = {},
): Promise<string> {
  return new SignJWT({
    device_id: device.deviceId,
    routing_id: device.routingId.toString('base64url'),
    scope: overrides.scope ?? 'session',
    cnf: { jkt: device.jwkThumbprint },
  })
    .setProtectedHeader({
      alg: 'ES256',
      typ: 'at+jwt',
      kid: 'test-signing-key',
    })
    .setSubject(device.accountId)
    .setIssuer(overrides.issuer ?? env.issuer)
    .setAudience(overrides.audience ?? env.audience)
    .setIssuedAt()
    .setExpirationTime('10m')
    .setJti(`access-${randomUUID()}`)
    .sign(env.signingPrivateKey);
}

export async function makeDpopProof(options: {
  method: string;
  htu: string;
  accessToken: string;
  device: TestDevice;
  jti?: string;
  iat?: number;
}): Promise<string> {
  const accessTokenHash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(options.accessToken),
  );
  const ath = Buffer.from(accessTokenHash).toString('base64url');
  return new SignJWT({
    jti: options.jti ?? `dpop-${randomUUID()}`,
    htm: options.method,
    htu: options.htu,
    iat: options.iat ?? Math.floor(Date.now() / 1000),
    ath,
  })
    .setProtectedHeader({
      alg: 'ES256',
      typ: 'dpop+jwt',
      jwk: options.device.publicJwk,
    })
    .sign(options.device.privateKey);
}

export async function authHeaders(
  env: TestEnvironment & { signingPrivateKey: KeyLike },
  device: TestDevice,
  method: string,
  path: string,
  accessToken?: string,
): Promise<{ authorization: string; dpop: string }> {
  const token = accessToken ?? (await signAccessToken(env, device));
  const proof = await makeDpopProof({
    method,
    htu: `${env.publicOrigin}${path}`,
    accessToken: token,
    device,
  });
  return { authorization: `DPoP ${token}`, dpop: proof };
}
