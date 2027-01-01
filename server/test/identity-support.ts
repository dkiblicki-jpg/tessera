import { PGlite } from '@electric-sql/pglite';
import { generateKeyPair, exportJWK, SignJWT, importJWK, calculateJwkThumbprint } from 'jose';
import type { JWK } from 'jose';
import { authenticator } from 'otplib';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import {
  SqlDpopReplayStore,
  type AuthContext,
  type DpopReplayStore,
} from '../src/auth.js';
import { defaultIdentityConfig, type IdentityConfig } from '../src/identity/config.js';
import type { AttestationVerifier } from '../src/identity/attestation.js';
import { IdentityService } from '../src/identity/service.js';
import type { RelayRevoker, RelayDrainReason } from '../src/identity/relay-revoker.js';
import { RecordingSmsSender } from '../src/identity/sms.js';
import type { DeviceRegistrationInput } from '../src/identity/types.js';
import type { Sql } from '../src/sql.js';
import { EphemeralKeyService } from './identity-test-support.js';
import { SoftwareAuthenticator } from './webauthn-test-support.js';

export class RecordingRelayRevoker implements RelayRevoker {
  readonly calls: Array<{ routingIds: Buffer[]; reason: RelayDrainReason }> = [];
  failNext = false;

  async drain(
    routingIds: readonly Buffer[],
    reason: RelayDrainReason,
  ): Promise<void> {
    this.calls.push({ routingIds: routingIds.map((id) => Buffer.from(id)), reason });
    if (this.failNext) {
      this.failNext = false;
      throw new Error('relay_unavailable');
    }
  }
}

export interface IdentityEnv {
  db: PGlite;
  sql: Sql;
  keys: EphemeralKeyService;
  sms: RecordingSmsSender;
  replay: DpopReplayStore;
  revoker: RecordingRelayRevoker;
  service: IdentityService;
  config: IdentityConfig;
  clock: { now: Date };
  close(): Promise<void>;
}

export async function createIdentityEnv(
  overrides: Partial<IdentityConfig> = {},
  options: { attestation?: AttestationVerifier } = {},
): Promise<IdentityEnv> {
  const db = new PGlite();
  await db.waitReady;
  for (const file of [
    '001_accounts.sql',
    '002_relay_drains.sql',
    '003_push_tokens.sql',
    '004_recovery_requests.sql',
    '005_attestation_replays.sql',
    '006_passkey_labels.sql',
    '007_invite_registration.sql',
    '008_admin_ui.sql',
    '009_user_addresses.sql',
    '010_federation_peers.sql',
    '011_federation_replays.sql',
  ]) {
    const path = fileURLToPath(
      new URL(`../migrations/accounts/${file}`, import.meta.url),
    );
    await db.exec(await readFile(path, 'utf8'));
  }
  const sql: Sql = {
    async query<T extends Record<string, unknown>>(
      text: string,
      params: readonly unknown[] = [],
    ) {
      const result = await db.query<T>(text, params as unknown[]);
      return { rows: result.rows };
    },
    async transaction<T>(fn: (tx: Sql) => Promise<T>): Promise<T> {
      return db.transaction(async (tx) =>
        fn({
          async query<U extends Record<string, unknown>>(
            text: string,
            params: readonly unknown[] = [],
          ) {
            const result = await tx.query<U>(text, params as unknown[]);
            return { rows: result.rows };
          },
          async transaction<U>(nested: (tx2: Sql) => Promise<U>): Promise<U> {
            return db.transaction(async (tx2) => nested(sql));
          },
        }),
      );
    },
  };
  const keys = new EphemeralKeyService();
  const sms = new RecordingSmsSender();
  const replay = new SqlDpopReplayStore(sql);
  const revoker = new RecordingRelayRevoker();
  const clock = { now: new Date('2027-01-01T00:00:00.000Z') };
  const config = defaultIdentityConfig({
    rpId: 'auth.test',
    expectedOrigin: 'https://auth.test',
    publicOrigin: 'https://auth.test',
    issuer: 'https://auth.test',
    audience: 'tessera-api',
    ...overrides,
  });
  const service = new IdentityService({
    sql,
    keys,
    sms,
    replayStore: replay,
    config,
    relayRevoker: revoker,
    ...(options.attestation === undefined
      ? {}
      : { attestation: options.attestation }),
    now: () => clock.now,
  });
  return {
    db,
    sql,
    keys,
    sms,
    replay,
    revoker,
    service,
    config,
    clock,
    close: () => db.close(),
  };
}

export interface TestDeviceWithKey {
  input: DeviceRegistrationInput;
  privateKey: Awaited<ReturnType<typeof importJWK>>;
  publicJwk: JWK;
  thumbprint: string;
}

export async function createDeviceInput(): Promise<TestDeviceWithKey> {
  const dpop = await generateKeyPair('ES256', { extractable: true });
  const jwk = await exportJWK(dpop.publicKey);
  jwk.alg = 'ES256';
  jwk.use = 'sig';
  const publicJwk = jwk as JWK;
  const input: DeviceRegistrationInput = {
    name: 'Test device',
    platform: 'android',
    dpopJwk: publicJwk,
    identityKey: randomBytes(33).toString('base64url'),
    registrationId: 1234,
    signedPreKey: {
      id: 1,
      publicKey: randomBytes(33).toString('base64url'),
      signature: randomBytes(64).toString('base64url'),
    },
    kyberPreKey: {
      id: 2,
      publicKey: randomBytes(80).toString('base64url'),
      signature: randomBytes(64).toString('base64url'),
    },
    oneTimePreKeys: [
      {
        id: 3,
        publicKey: randomBytes(33).toString('base64url'),
      },
    ],
  };
  return {
    input,
    privateKey: dpop.privateKey,
    publicJwk,
    thumbprint: await calculateJwkThumbprint(publicJwk, 'sha256'),
  };
}

export async function refreshDpopProof(
  env: IdentityEnv,
  device: TestDeviceWithKey,
  path = '/v1/auth/token/refresh',
  now = env.clock.now,
): Promise<string> {
  return new SignJWT({
    jti: `refresh-${randomUUID()}`,
    htm: 'POST',
    htu: `${env.config.publicOrigin}${path}`,
    iat: Math.floor(now.getTime() / 1000),
  })
    .setProtectedHeader({
      alg: 'ES256',
      typ: 'dpop+jwt',
      jwk: device.publicJwk,
    })
    .sign(device.privateKey);
}

export function contextFromAccessToken(token: string): AuthContext & {
  accountId: string;
  deviceId: string;
  routingId: Buffer;
} {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('not a JWT');
  const payload = JSON.parse(
    Buffer.from(parts[1] ?? '', 'base64url').toString('utf8'),
  ) as {
    sub: string;
    device_id: string;
    routing_id: string;
    scope: string;
    exp: number;
    cnf: { jkt: string };
  };
  return {
    accountId: payload.sub,
    deviceId: payload.device_id,
    routingId: Buffer.from(payload.routing_id, 'base64url'),
    scopes: new Set(payload.scope.split(/\s+/u)),
    dpopThumbprint: payload.cnf.jkt,
    expiresAt: new Date(payload.exp * 1000),
  };
}

export async function recoveryHashes(): Promise<string[]> {
  const argon2 = await import('argon2');
  const hashes: string[] = [];
  for (let index = 0; index < 10; index += 1) {
    hashes.push(
      await argon2.default.hash(`recovery-${index}`, {
        type: argon2.default.argon2id,
        memoryCost: 4096,
        timeCost: 1,
        parallelism: 1,
      }),
    );
  }
  return hashes;
}

export function totpCode(secret: string, now: Date): string {
  return authenticator
    .create({
      ...authenticator.allOptions(),
      epoch: now.getTime(),
      window: 1,
    })
    .generate(secret);
}

export interface RegisteredAccount {
  accountId: string;
  authn: SoftwareAuthenticator;
  secret: string;
  device: TestDeviceWithKey;
  tokens: import('../src/identity/types.js').SessionTokens;
}

export async function registerAccount(
  env: IdentityEnv,
  phone: string,
): Promise<RegisteredAccount> {
  const started = await env.service.startSms(phone);
  const bodyText = env.sms.messages.at(-1)?.body ?? '';
  const match = /([0-9]{6})/u.exec(bodyText);
  if (match?.[1] === undefined) throw new Error('SMS code not found');
  const verified = await env.service.verifySms(started.challenge_id, match[1]);
  if (verified.mode !== 'registration' || verified.ticket === undefined) {
    throw new Error('registration ticket not issued');
  }
  const ticket = verified.ticket;
  const rows = await env.db.query<{ id: string }>(
    `SELECT id FROM accounts WHERE status = 'pending' ORDER BY created_at DESC LIMIT 1`,
  );
  const accountId = rows.rows[0]?.id;
  if (accountId === undefined) throw new Error('pending account not found');
  const authn = await SoftwareAuthenticator.create({
    rpId: env.config.rpId,
    origin: env.config.expectedOrigin,
    userHandle: accountId,
  });
  const begin = await env.service.beginPasskeyRegistration(ticket);
  const options = begin.options as { challenge: string };
  await env.service.completePasskeyRegistration({
    flowId: begin.flow_id,
    response: authn.registration(options.challenge),
  });
  const secret = authenticator.generateSecret(20);
  await env.service.enrollTotp(ticket, secret);
  await env.service.confirmTotpEnrollment(ticket, totpCode(secret, env.clock.now));
  await env.service.storeRecoveryCodes(ticket, await recoveryHashes());
  const device = await createDeviceInput();
  const tokens = await env.service.completeRegistration(ticket, device.input);
  return { accountId, authn, secret, device, tokens };
}

export async function accessHeaders(
  env: IdentityEnv,
  device: TestDeviceWithKey,
  method: string,
  path: string,
  accessToken: string,
  now = env.clock.now,
): Promise<{ authorization: string; dpop: string }> {
  const ath = createHash('sha256')
    .update(accessToken, 'ascii')
    .digest('base64url');
  const proof = await new SignJWT({
    jti: `access-${randomUUID()}`,
    htm: method,
    htu: `${env.config.publicOrigin}${path}`,
    iat: Math.floor(now.getTime() / 1000),
    ath,
  })
    .setProtectedHeader({
      alg: 'ES256',
      typ: 'dpop+jwt',
      jwk: device.publicJwk,
    })
    .sign(device.privateKey);
  return { authorization: `DPoP ${accessToken}`, dpop: proof };
}

export { randomUUID };
