import { createLocalJWKSet } from 'jose';
import { authenticator } from 'otplib';
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { DeviceAuthenticator } from '../src/auth.js';
import { buildAuthApp } from '../src/identity/http.js';
import type { SessionTokens } from '../src/identity/types.js';
import {
  accessHeaders,
  contextFromAccessToken,
  createDeviceInput,
  createIdentityEnv,
  recoveryHashes,
  refreshDpopProof,
  registerAccount,
  type IdentityEnv,
  type RegisteredAccount,
} from './identity-support.js';
import { EphemeralKeyService } from './identity-test-support.js';
import { SoftwareAuthenticator } from './webauthn-test-support.js';

function codeFromSms(env: IdentityEnv): string {
  const body = env.sms.messages.at(-1)?.body;
  const match = body === undefined ? null : /([0-9]{6})/u.exec(body);
  if (match?.[1] === undefined) throw new Error('SMS code not found');
  return match[1];
}

function totpCode(secret: string, now: Date): string {
  return authenticator
    .create({
      ...authenticator.allOptions(),
      epoch: now.getTime(),
      window: 1,
    })
    .generate(secret);
}

async function httpStepUp(
  env: IdentityEnv,
  account: RegisteredAccount,
  action: string,
): Promise<{ auth: ReturnType<typeof contextFromAccessToken>; token: string }> {
  env.clock.now = new Date(env.clock.now.getTime() + 30_000);
  const auth = contextFromAccessToken(account.tokens.access_token);
  const begin = await env.service.beginStepUp(auth, action);
  const options = begin.options as PublicKeyCredentialRequestOptionsJSON;
  const result = await env.service.verifyStepUp(
    auth,
    begin.flow_id,
    account.authn.assertion(options.challenge),
    totpCode(account.secret, env.clock.now),
  );
  return { auth, token: result.step_up_token };
}

describe('auth HTTP API', () => {
  let env: IdentityEnv;
  let app: FastifyInstance;
  let deviceAuthenticator: DeviceAuthenticator;
  const internalToken = 'test-internal-service-token';

  beforeAll(async () => {
    env = await createIdentityEnv();
    deviceAuthenticator = new DeviceAuthenticator({
      jwks: createLocalJWKSet(await env.keys.jwks()),
      issuer: env.config.issuer,
      audience: env.config.audience,
      publicOrigin: env.config.publicOrigin,
      replayStore: env.replay,
      now: () => env.clock.now,
    });
    app = buildAuthApp({
      service: env.service,
      authenticator: deviceAuthenticator,
      keys: env.keys,
      config: env.config,
      internalServiceToken: internalToken,
      logger: false,
    });
    await app.ready();
  });

  afterAll(async () => {
    await app.close();
    await env.close();
  });

  it('completes registration, serves devices with DPoP, and refreshes tokens', async () => {
    const smsStart = await app.inject({
      method: 'POST',
      url: '/v1/registration/sms/start',
      payload: { phone: '+14155550101' },
    });
    expect(smsStart.statusCode).toBe(202);
    const smsChallenge = smsStart.json().challenge_id as string;

    const smsVerify = await app.inject({
      method: 'POST',
      url: '/v1/registration/sms/verify',
      payload: { challenge_id: smsChallenge, code: codeFromSms(env) },
    });
    expect(smsVerify.statusCode).toBe(200);
    expect(smsVerify.json().mode).toBe('registration');
    const ticket = smsVerify.json().ticket as string;

    const accountRows = await env.db.query<{ id: string }>(
      'SELECT id FROM accounts WHERE status = $1',
      ['pending'],
    );
    const accountId = accountRows.rows[0]?.id;
    expect(accountId).toBeTruthy();
    const authn = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: accountId!,
    });

    const begin = await app.inject({
      method: 'POST',
      url: '/v1/auth/webauthn/register/begin',
      payload: { ticket },
    });
    expect(begin.statusCode).toBe(200);
    const options = begin.json().options as PublicKeyCredentialCreationOptionsJSON;
    const complete = await app.inject({
      method: 'POST',
      url: '/v1/auth/webauthn/register/complete',
      payload: {
        flow_id: begin.json().flow_id,
        response: authn.registration(options.challenge),
      },
    });
    expect(complete.statusCode).toBe(200);

    const secret = authenticator.generateSecret(20);
    const enroll = await app.inject({
      method: 'POST',
      url: '/v1/auth/totp/enroll',
      payload: { ticket, secret_base32: secret },
    });
    expect(enroll.statusCode).toBe(200);
    const confirm = await app.inject({
      method: 'POST',
      url: '/v1/auth/totp/confirm',
      payload: { ticket, code: totpCode(secret, env.clock.now) },
    });
    expect(confirm.statusCode).toBe(200);

    const recovery = await app.inject({
      method: 'POST',
      url: '/v1/auth/recovery-codes',
      payload: { ticket, code_hashes: await recoveryHashes() },
    });
    expect(recovery.statusCode).toBe(200);

    const device = await createDeviceInput();
    const registration = await app.inject({
      method: 'POST',
      url: '/v1/registration/complete',
      payload: {
        ticket,
        device: device.input,
        recovery_confirmed: true,
      },
    });
    expect(registration.statusCode).toBe(201);
    expect(registration.headers['cache-control']).toBe('no-store');
    const tokens = registration.json() as SessionTokens;

    const deviceHeaders = await accessHeaders(
      env,
      device,
      'GET',
      '/v1/devices',
      tokens.access_token,
    );
    const devices = await app.inject({
      method: 'GET',
      url: '/v1/devices',
      headers: deviceHeaders,
    });
    expect(devices.statusCode).toBe(200);
    expect(devices.json().items).toHaveLength(1);
    expect(devices.json().items[0].current).toBe(true);

    const noProof = await app.inject({
      method: 'GET',
      url: '/v1/devices',
      headers: { authorization: `DPoP ${tokens.access_token}` },
    });
    expect(noProof.statusCode).toBe(401);

    const refresh = await app.inject({
      method: 'POST',
      url: '/v1/auth/token/refresh',
      headers: {
        dpop: await refreshDpopProof(env, device),
      },
      payload: { refresh_token: tokens.refresh_token },
    });
    expect(refresh.statusCode).toBe(200);
    const rotated = refresh.json() as SessionTokens;
    expect(rotated.access_token).not.toBe(tokens.access_token);

    const reuse = await app.inject({
      method: 'POST',
      url: '/v1/auth/token/refresh',
      headers: {
        dpop: await refreshDpopProof(env, device),
      },
      payload: { refresh_token: tokens.refresh_token },
    });
    expect(reuse.statusCode).toBe(401);

    const deviceRow = await env.db.query<{ id: string }>(
      `SELECT id FROM devices LIMIT 1`,
    );
    const deviceId = deviceRow.rows[0]?.id;
    expect(deviceId).toBeTruthy();
    const wrongToken = await app.inject({
      method: 'POST',
      url: '/internal/auth/device-status',
      headers: { authorization: 'Bearer wrong' },
      payload: { device_id: deviceId },
    });
    expect(wrongToken.statusCode).toBe(401);
    const active = await app.inject({
      method: 'POST',
      url: '/internal/auth/device-status',
      headers: { authorization: `Bearer ${internalToken}` },
      payload: { device_id: deviceId },
    });
    expect(active.statusCode).toBe(200);
    expect(active.json().active).toBe(true);

    await env.db.query(`UPDATE devices SET status = 'revoked' WHERE id = $1`, [deviceId]);
    const revoked = await app.inject({
      method: 'POST',
      url: '/internal/auth/device-status',
      headers: { authorization: `Bearer ${internalToken}` },
      payload: { device_id: deviceId },
    });
    expect(revoked.statusCode).toBe(200);
    expect(revoked.json().active).toBe(false);
  });

  it('rotates recovery codes over HTTP only with a recovery.rotate step-up', async () => {
    const account = await registerAccount(env, '+14155550131');
    const { token } = await httpStepUp(env, account, 'recovery.rotate');
    const makeHeaders = () => accessHeaders(
      env,
      account.device,
      'POST',
      '/v1/account/recovery-codes/rotate',
      account.tokens.access_token,
    );
    const response = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: {
        code_hashes: await recoveryHashes(),
        step_up_token: token,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ count: 10 });

    const wrongAction = await httpStepUp(env, account, 'device.revoke');
    const wrong = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: {
        code_hashes: await recoveryHashes(),
        step_up_token: wrongAction.token,
      },
    });
    expect(wrong.statusCode).toBe(401);
  });

  it('rejects invalid recovery hashes and does not consume the step-up grant', async () => {
    const account = await registerAccount(env, '+14155550133');
    const { token } = await httpStepUp(env, account, 'recovery.rotate');
    const makeHeaders = () => accessHeaders(
      env,
      account.device,
      'POST',
      '/v1/account/recovery-codes/rotate',
      account.tokens.access_token,
    );
    const before = await env.db.query<{ code_hash: string }>(
      `SELECT code_hash FROM recovery_codes WHERE account_id = $1`,
      [account.accountId],
    );
    const invalid = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: {
        code_hashes: Array.from({ length: 10 }, () => 'plaintext-not-a-hash'),
        step_up_token: token,
      },
    });
    expect(invalid.statusCode).toBe(400);
    const after = await env.db.query<{ code_hash: string }>(
      `SELECT code_hash FROM recovery_codes WHERE account_id = $1`,
      [account.accountId],
    );
    expect(new Set(after.rows.map((row) => row.code_hash))).toEqual(
      new Set(before.rows.map((row) => row.code_hash)),
    );

    const valid = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: { code_hashes: await recoveryHashes(), step_up_token: token },
    });
    expect(valid.statusCode).toBe(200);
    const reuse = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: { code_hashes: await recoveryHashes(), step_up_token: token },
    });
    expect(reuse.statusCode).toBe(401);
  });

  it('rejects an invalid new TOTP code without consuming the reset grant', async () => {
    const account = await registerAccount(env, '+14155550134');
    const { token } = await httpStepUp(env, account, 'totp.reset');
    const makeHeaders = () => accessHeaders(
      env,
      account.device,
      'POST',
      '/v1/account/totp/reset',
      account.tokens.access_token,
    );
    const newSecret = authenticator.generateSecret(20);
    const invalid = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: newSecret,
        code: totpCode(account.secret, env.clock.now),
        step_up_token: token,
      },
    });
    expect(invalid.statusCode).toBe(401);

    const valid = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: newSecret,
        code: totpCode(newSecret, env.clock.now),
        step_up_token: token,
      },
    });
    expect(valid.statusCode).toBe(200);
    const reuse = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: newSecret,
        code: totpCode(newSecret, env.clock.now),
        step_up_token: token,
      },
    });
    expect(reuse.statusCode).toBe(401);
  });

  it('rejects malformed recovery rotation bodies without consuming the grant', async () => {
    const account = await registerAccount(env, '+14155550135');
    const { token } = await httpStepUp(env, account, 'recovery.rotate');
    const makeHeaders = () => accessHeaders(
      env,
      account.device,
      'POST',
      '/v1/account/recovery-codes/rotate',
      account.tokens.access_token,
    );
    const hashes = await recoveryHashes();
    const duplicate = [...hashes.slice(0, 9), hashes[0]];
    const missingToken = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: { code_hashes: hashes },
    });
    expect(missingToken.statusCode).toBe(400);
    const wrongCount = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: { code_hashes: hashes.slice(0, 9), step_up_token: token },
    });
    expect(wrongCount.statusCode).toBe(400);
    const duplicateHashes = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: { code_hashes: duplicate, step_up_token: token },
    });
    expect(duplicateHashes.statusCode).toBe(400);
    const valid = await app.inject({
      method: 'POST',
      url: '/v1/account/recovery-codes/rotate',
      headers: await makeHeaders(),
      payload: { code_hashes: hashes, step_up_token: token },
    });
    expect(valid.statusCode).toBe(200);
  });

  it('rejects malformed TOTP reset bodies without consuming the grant', async () => {
    const account = await registerAccount(env, '+14155550136');
    const { token } = await httpStepUp(env, account, 'totp.reset');
    const makeHeaders = () => accessHeaders(
      env,
      account.device,
      'POST',
      '/v1/account/totp/reset',
      account.tokens.access_token,
    );
    const secret = authenticator.generateSecret(20);
    const missingToken = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: secret,
        code: totpCode(secret, env.clock.now),
      },
    });
    expect(missingToken.statusCode).toBe(400);
    const malformedSecret = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: 'not-a-valid-totp-secret!!',
        code: totpCode(secret, env.clock.now),
        step_up_token: token,
      },
    });
    expect(malformedSecret.statusCode).toBe(400);
    const malformedCode = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: secret,
        code: '12345',
        step_up_token: token,
      },
    });
    expect(malformedCode.statusCode).toBe(400);
    const valid = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers: await makeHeaders(),
      payload: {
        secret_base32: secret,
        code: totpCode(secret, env.clock.now),
        step_up_token: token,
      },
    });
    expect(valid.statusCode).toBe(200);
  });

  it('renames a device and lists passkeys over HTTP', async () => {
    const account = await registerAccount(env, '+14155550146');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const devicePath = `/v1/devices/${auth.deviceId}`;
    const rename = await app.inject({
      method: 'PATCH',
      url: devicePath,
      headers: await accessHeaders(
        env,
        account.device,
        'PATCH',
        devicePath,
        account.tokens.access_token,
      ),
      payload: { name: 'HTTP Phone' },
    });
    expect(rename.statusCode).toBe(200);
    const devices = await env.service.listDevices(auth);
    expect(devices[0]?.device_name).toBe('HTTP Phone');

    const list = await app.inject({
      method: 'GET',
      url: '/v1/account/passkeys',
      headers: await accessHeaders(
        env,
        account.device,
        'GET',
        '/v1/account/passkeys',
        account.tokens.access_token,
      ),
    });
    expect(list.statusCode).toBe(200);
    const passkeys = list.json().passkeys as Array<{ label: string | null }>;
    expect(passkeys).toHaveLength(1);
    expect(passkeys[0]?.label).toBeNull();
  });

  it('adds, labels and removes passkeys over HTTP while refusing the last one', async () => {
    const account = await registerAccount(env, '+14155550147');
    const headersFor = (method: string, path: string) =>
      accessHeaders(
        env,
        account.device,
        method,
        path,
        account.tokens.access_token,
      );
    const addStep = await httpStepUp(env, account, 'passkey.add');
    const begin = await app.inject({
      method: 'POST',
      url: '/v1/account/passkeys/begin',
      headers: await headersFor('POST', '/v1/account/passkeys/begin'),
      payload: { step_up_token: addStep.token },
    });
    expect(begin.statusCode).toBe(200);
    const options = begin.json().options as PublicKeyCredentialCreationOptionsJSON;
    const backup = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: account.accountId,
    });
    const complete = await app.inject({
      method: 'POST',
      url: '/v1/account/passkeys/complete',
      headers: await headersFor('POST', '/v1/account/passkeys/complete'),
      payload: {
        flow_id: begin.json().flow_id,
        response: backup.registration(options.challenge),
      },
    });
    expect(complete.statusCode).toBe(200);
    expect(complete.json().verified).toBe(true);

    const listPath = '/v1/account/passkeys';
    const list = async () =>
      app.inject({
        method: 'GET',
        url: listPath,
        headers: await headersFor('GET', listPath),
      });
    const listed = await list();
    expect(listed.statusCode).toBe(200);
    const passkeys = listed.json().passkeys as Array<{ id: string; label: string | null }>;
    expect(passkeys).toHaveLength(2);
    const backupId = passkeys[1]!.id;

    const renamePath = `/v1/account/passkeys/${backupId}`;
    const rename = await app.inject({
      method: 'PATCH',
      url: renamePath,
      headers: await headersFor('PATCH', renamePath),
      payload: { label: 'Backup' },
    });
    expect(rename.statusCode).toBe(200);
    expect((await list()).json().passkeys[1].label).toBe('Backup');

    const removeStep = await httpStepUp(env, account, 'passkey.remove');
    const remove = await app.inject({
      method: 'DELETE',
      url: renamePath,
      headers: await headersFor('DELETE', renamePath),
      payload: { step_up_token: removeStep.token },
    });
    expect(remove.statusCode).toBe(200);
    const afterRemove = (await list()).json().passkeys as Array<{ id: string }>;
    expect(afterRemove).toHaveLength(1);

    const lastStep = await httpStepUp(env, account, 'passkey.remove');
    const lastPath = `/v1/account/passkeys/${afterRemove[0]!.id}`;
    const last = await app.inject({
      method: 'DELETE',
      url: lastPath,
      headers: await headersFor('DELETE', lastPath),
      payload: { step_up_token: lastStep.token },
    });
    expect(last.statusCode).toBe(409);
    expect((await list()).json().passkeys).toHaveLength(1);
  });

  it('redeems an invite into a registration ticket over HTTP', async () => {
    const invite = await env.service.createInvite('invitee', env.clock.now);
    const response = await app.inject({
      method: 'POST',
      url: '/v1/registration/invite',
      payload: { code: invite.code },
    });
    expect(response.statusCode).toBe(200);
    expect(typeof response.json().ticket).toBe('string');

    const reused = await app.inject({
      method: 'POST',
      url: '/v1/registration/invite',
      payload: { code: invite.code },
    });
    expect(reused.statusCode).toBe(401);

    const accounts = await env.sql.query<{ phone_enc: Uint8Array | null }>(
      'SELECT phone_enc FROM accounts WHERE phone_enc IS NULL',
    );
    expect(accounts.rows.length).toBeGreaterThan(0);
  });

  it('publishes federation discovery metadata', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/.well-known/tessera-federation.json',
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      version: 'tessera-federation/1',
      domain: env.config.rpId,
      endpoint: `${env.config.publicOrigin}/_federation/v1`,
    });
    expect(response.json().server_keys.keys.length).toBeGreaterThan(0);
  });

  it('publishes the dedicated federation key when configured', async () => {
    const federationKeys = new EphemeralKeyService();
    const separateApp = buildAuthApp({
      service: env.service,
      authenticator: deviceAuthenticator,
      keys: env.keys,
      federationKeys,
      config: env.config,
      logger: false,
    });
    await separateApp.ready();
    try {
      const response = await separateApp.inject({
        method: 'GET',
        url: '/.well-known/tessera-federation.json',
      });
      expect(response.statusCode).toBe(200);
      expect(response.json().server_keys).toEqual(
        await federationKeys.jwks(),
      );
      expect(response.json().server_keys).not.toEqual(await env.keys.jwks());
    } finally {
      await separateApp.close();
    }
  });

  it('serves Android asset links for the configured signing certificate', async () => {
    const fingerprint = 'AA:'.repeat(31) + 'AA';
    const assetApp = buildAuthApp({
      service: env.service,
      authenticator: deviceAuthenticator,
      keys: env.keys,
      config: env.config,
      internalServiceToken: internalToken,
      androidAssetLinkFingerprints: [fingerprint],
      logger: false,
    });
    await assetApp.ready();
    try {
      const response = await assetApp.inject({
        method: 'GET',
        url: '/.well-known/assetlinks.json',
      });
      expect(response.statusCode).toBe(200);
      expect(response.headers['content-type']).toContain('application/json');
      expect(response.json()).toEqual([
        {
          relation: ['delegate_permission/common.get_login_creds'],
          target: {
            namespace: 'android_app',
            package_name: 'com.tessera.app',
            sha256_cert_fingerprints: [fingerprint],
          },
        },
      ]);
    } finally {
      await assetApp.close();
    }
  });

  it('resets TOTP over HTTP before accepting the new secret', async () => {
    const account = await registerAccount(env, '+14155550132');
    const { token } = await httpStepUp(env, account, 'totp.reset');
    const headers = await accessHeaders(
      env,
      account.device,
      'POST',
      '/v1/account/totp/reset',
      account.tokens.access_token,
    );
    const newSecret = authenticator.generateSecret(20);
    const response = await app.inject({
      method: 'POST',
      url: '/v1/account/totp/reset',
      headers,
      payload: {
        secret_base32: newSecret,
        code: totpCode(newSecret, env.clock.now),
        step_up_token: token,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ confirmed: true });
  });
});
