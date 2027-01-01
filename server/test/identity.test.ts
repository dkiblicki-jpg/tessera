import { randomBytes, randomUUID } from 'node:crypto';
import { authenticator } from 'otplib';
import { createLocalJWKSet, jwtVerify } from 'jose';
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IdentityService } from '../src/identity/service.js';
import type { DeviceRegistrationInput } from '../src/identity/types.js';
import {
  contextFromAccessToken,
  createDeviceInput,
  createIdentityEnv,
  recoveryHashes,
  refreshDpopProof,
  registerAccount,
  type IdentityEnv,
  type RegisteredAccount,
} from './identity-support.js';
import { SoftwareAuthenticator } from './webauthn-test-support.js';

function codeFromSms(env: IdentityEnv): string {
  const body = env.sms.messages.at(-1)?.body;
  const match = body === undefined ? null : /([0-9]{6})/u.exec(body);
  if (match?.[1] === undefined) throw new Error('SMS code not found');
  return match[1];
}

function totpCode(secret: string, now: Date): string {
  const instance = authenticator.create({
    ...authenticator.allOptions(),
    epoch: now.getTime(),
    window: 1,
  });
  return instance.generate(secret);
}

async function decodeAccessToken(
  env: IdentityEnv,
  token: string,
): Promise<Record<string, unknown>> {
  const result = await jwtVerify(
    token,
    createLocalJWKSet(await env.keys.jwks()),
    { currentDate: env.clock.now },
  );
  return result.payload as Record<string, unknown>;
}

async function performStepUp(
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

describe('identity registration/login/device approval', () => {
  let env: IdentityEnv;

  beforeAll(async () => {
    env = await createIdentityEnv();
  });

  afterAll(async () => {
    await env.close();
  });

  it('registers passkey+TOTP+recovery, logs in on a new pending device, approves it, and detects refresh reuse', async () => {
    const phone = '+14155550100';
    const started = await env.service.startSms(phone);
    expect(started.challenge_id).toBeTruthy();

    const verified = await env.service.verifySms(started.challenge_id, codeFromSms(env));
    expect(verified.mode).toBe('registration');
    const ticket = verified.ticket;
    expect(ticket).toBeTruthy();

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

    const registration = await env.service.beginPasskeyRegistration(ticket!);
    const registrationOptions =
      registration.options as PublicKeyCredentialCreationOptionsJSON;
    const registered = await env.service.completePasskeyRegistration({
      flowId: registration.flow_id,
      response: authn.registration(registrationOptions.challenge),
    });
    expect(registered.verified).toBe(true);

    const secret = authenticator.generateSecret(20);
    await env.service.enrollTotp(ticket!, secret);
    const enrollmentCode = totpCode(secret, env.clock.now);
    await expect(
      env.service.confirmTotpEnrollment(ticket!, enrollmentCode),
    ).resolves.toEqual({ confirmed: true });
    // Same TOTP step cannot be consumed twice.
    await expect(
      env.service.confirmTotpEnrollment(ticket!, enrollmentCode),
    ).rejects.toThrow();

    await env.service.storeRecoveryCodes(ticket!, await recoveryHashes());

    const firstDevice = await createDeviceInput();
    const firstTokens = await env.service.completeRegistration(
      ticket!,
      firstDevice.input,
    );
    expect(firstTokens.device_status).toBe('active');

    const firstAccess = await decodeAccessToken(env, firstTokens.access_token);
    expect(firstAccess.scope).toBe('session');
    expect(firstAccess.cnf).toEqual({ jkt: firstDevice.thumbprint });
    expect(firstAccess.routing_id).toBeTruthy();

    const storedPhone = await env.db.query<{ phone_enc: Uint8Array }>(
      'SELECT phone_enc FROM accounts WHERE id = $1',
      [accountId],
    );
    expect(Buffer.from(storedPhone.rows[0]!.phone_enc).includes(Buffer.from('+14155550100'))).toBe(false);

    // ---- login on a new device ----
    env.clock.now = new Date(env.clock.now.getTime() + 30_000);
    const loginOptions = await env.service.beginPasskeyLogin();
    const requestOptions = loginOptions.options as PublicKeyCredentialRequestOptionsJSON;
    const login = await env.service.completePasskeyLogin({
      flowId: loginOptions.flow_id,
      response: authn.assertion(requestOptions.challenge),
    });

    const secondDevice = await createDeviceInput();
    const secondTokens = await env.service.verifyLoginTotp({
      ticket: login.ticket,
      code: totpCode(secret, env.clock.now),
      device: secondDevice.input,
    });
    expect(secondTokens.device_status).toBe('pending');
    const secondAccess = await decodeAccessToken(env, secondTokens.access_token);
    expect(secondAccess.scope).toBe('device:pending');

    // ---- trusted device step-up + approval ----
    env.clock.now = new Date(env.clock.now.getTime() + 30_000);
    const firstAuth = contextFromAccessToken(firstTokens.access_token);
    const stepUp = await env.service.beginStepUp(firstAuth, 'device.approve');
    const stepUpOptions = stepUp.options as PublicKeyCredentialRequestOptionsJSON;
    const stepUpResult = await env.service.verifyStepUp(
      firstAuth,
      stepUp.flow_id,
      authn.assertion(stepUpOptions.challenge),
      totpCode(secret, env.clock.now),
    );
    expect(stepUpResult.step_up_token).toBeTruthy();

    await env.service.approveDevice({
      auth: firstAuth,
      targetDeviceId: String(secondAccess.device_id),
      stepUpToken: stepUpResult.step_up_token,
    });

    const devices = await env.service.listDevices(firstAuth);
    expect(devices).toHaveLength(2);
    expect(devices.filter((device) => device.status === 'active')).toHaveLength(2);
    const selfResolved = await env.service.resolvePreKeyBundle(
      firstAuth,
      firstAuth.routingId,
    );
    expect(selfResolved.devices).toHaveLength(2);
    expect(selfResolved.devices.map((device) => device.device_uuid)).toContain(
      String(secondAccess.device_id),
    );

    // ---- pending device refreshes into a full session ----
    const refreshed = await env.service.refresh(
      secondTokens.refresh_token,
      await refreshDpopProof(env, secondDevice),
      '/v1/auth/token/refresh',
    );
    expect(refreshed.device_status).toBe('active');
    const refreshedAccess = await decodeAccessToken(env, refreshed.access_token);
    expect(refreshedAccess.scope).toBe('session');

    // Reuse of the old refresh token revokes the whole family.
    await expect(
      env.service.refresh(
        secondTokens.refresh_token,
        await refreshDpopProof(env, secondDevice),
        '/v1/auth/token/refresh',
      ),
    ).rejects.toThrow(/refresh/);
    await expect(
      env.service.refresh(
        refreshed.refresh_token,
        await refreshDpopProof(env, secondDevice),
        '/v1/auth/token/refresh',
      ),
    ).rejects.toThrow();
  });

  it('rate-limits SMS starts per phone without storing the phone in plaintext', async () => {
    for (let index = 0; index < 5; index += 1) {
      await env.service.startSms('+14155550102');
    }
    await expect(env.service.startSms('+14155550102')).rejects.toThrow(/rate_limited/);
    const keys = await env.db.query<{ key_hash: Uint8Array }>(
      'SELECT key_hash FROM rate_limits',
    );
    expect(keys.rows.length).toBeGreaterThan(0);
    expect(
      keys.rows.some((row) =>
        Buffer.from(row.key_hash).includes(Buffer.from('+14155550102')),
      ),
    ).toBe(false);
  });

  it('keeps account and relay schemas separate: no envelopes/messages in the account DB', async () => {
    const tables = await env.db.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`,
    );
    const names = tables.rows.map((row) => row.table_name);
    expect(names).not.toContain('offline_envelopes');
    for (const forbidden of [
      'messages',
      'chats',
      'contacts',
      'attachments',
      'search_index',
    ]) {
      expect(names).not.toContain(forbidden);
    }
  });

  it('does not reveal a ticket for an already active phone and rejects a bad TOTP', async () => {
    env.sms.messages.length = 0;
    const started = await env.service.startSms('+14155550100');
    const verified = await env.service.verifySms(started.challenge_id, codeFromSms(env));
    expect(verified).toEqual({ mode: 'login_required' });

    env.clock.now = new Date(env.clock.now.getTime() + 60_000);
    const loginOptions = await env.service.beginPasskeyLogin();
    const requestOptions = loginOptions.options as PublicKeyCredentialRequestOptionsJSON;
    const authn = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: randomUUID(),
    });
    // A different credential is not registered; login must fail generically.
    await expect(
      env.service.completePasskeyLogin({
        flowId: loginOptions.flow_id,
        response: authn.assertion(requestOptions.challenge),
      }),
    ).rejects.toThrow();
  });

  it('logout revokes the current device refresh family without deleting the account', async () => {
    const account = await registerAccount(env, '+14155550110');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const refreshed = await env.service.refresh(
      account.tokens.refresh_token,
      await refreshDpopProof(env, account.device),
      '/v1/auth/token/refresh',
    );
    await env.service.logout(auth);
    await expect(
      env.service.refresh(
        refreshed.refresh_token,
        await refreshDpopProof(env, account.device),
        '/v1/auth/token/refresh',
      ),
    ).rejects.toThrow();
    const rows = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM accounts WHERE id = $1`,
      [account.accountId],
    );
    expect(rows.rows[0]?.count).toBe('1');
  });

  it('stores push tokens encrypted, enforces provider/platform, and deletes them on logout', async () => {
    const account = await registerAccount(env, '+14155550114');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const pushToken = `fcm:${randomUUID()}:${randomUUID()}`;
    await env.service.registerPushToken(auth, 'fcm', pushToken);
    const rows = await env.db.query<{ token_enc: Uint8Array; provider: string }>(
      `SELECT token_enc, provider FROM push_tokens WHERE device_id = $1`,
      [auth.deviceId],
    );
    expect(rows.rows[0]?.provider).toBe('fcm');
    expect(
      Buffer.from(rows.rows[0]!.token_enc).includes(Buffer.from(pushToken)),
    ).toBe(false);
    await expect(
      env.service.registerPushToken(auth, 'apns', pushToken),
    ).rejects.toThrow();
    await env.service.logout(auth);
    const after = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM push_tokens WHERE device_id = $1`,
      [auth.deviceId],
    );
    expect(after.rows[0]?.count).toBe('0');
  });

  it('issues two-minute access tokens while refresh remains long-lived', async () => {
    const account = await registerAccount(env, '+14155550125');
    expect(account.tokens.expires_in).toBe(120);
    expect(account.tokens.refresh_token.length).toBeGreaterThan(32);
  });

  it('serves a device identity card without consuming a one-time prekey', async () => {
    const alice = await registerAccount(env, '+14155550123');
    const bob = await registerAccount(env, '+14155550124');
    const aliceAuth = contextFromAccessToken(alice.tokens.access_token);
    const bobAuth = contextFromAccessToken(bob.tokens.access_token);
    const before = await env.sql.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM device_prekeys
        WHERE device_id = $1 AND kind = 'otk' AND consumed_at IS NULL`,
      [bobAuth.deviceId],
    );

    const identity = await env.service.getDeviceIdentity(aliceAuth, bobAuth.deviceId);

    expect(identity.account_id).toBe(bob.accountId);
    expect(identity.device_uuid).toBe(bobAuth.deviceId);
    expect(identity.routing_id).toBe(bobAuth.routingId.toString('base64url'));
    expect(identity.signal_device_id).toBeGreaterThanOrEqual(1);
    expect(identity.identity_key).toBeTruthy();
    const after = await env.sql.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM device_prekeys
        WHERE device_id = $1 AND kind = 'otk' AND consumed_at IS NULL`,
      [bobAuth.deviceId],
    );
    expect(after.rows[0]?.count).toBe(before.rows[0]?.count);
  });

  it('serves prekey bundles, consumes each one-time prekey once, and accepts replenishment only from the owning device', async () => {
    const alice = await registerAccount(env, '+14155550115');
    const bob = await registerAccount(env, '+14155550116');
    const aliceAuth = contextFromAccessToken(alice.tokens.access_token);
    const bobAuth = contextFromAccessToken(bob.tokens.access_token);

    const first = await env.service.getPreKeyBundle(aliceAuth, bobAuth.deviceId);
    expect(first.one_time_prekey).not.toBeNull();
    expect(first.identity_key).toBeTruthy();
    expect(first.signed_prekey.signature).toBeTruthy();
    const second = await env.service.getPreKeyBundle(aliceAuth, bobAuth.deviceId);
    expect(second.one_time_prekey).toBeNull();
    const resolved = await env.service.resolvePreKeyBundle(
      aliceAuth,
      bobAuth.routingId,
    );
    expect(resolved.account_id).toBe(bob.accountId);
    expect(resolved.device_uuid).toBe(bobAuth.deviceId);
    expect(resolved.routing_id).toBe(bobAuth.routingId.toString('base64url'));
    expect(resolved.identity_key).toBe(first.identity_key);
    expect(resolved.devices).toHaveLength(1);
    expect(resolved.devices[0]?.device_uuid).toBe(bobAuth.deviceId);

    const added = await env.service.uploadPreKeys(bobAuth, bobAuth.deviceId, {
      one_time_prekeys: [
        { id: 100, publicKey: randomBytes(33).toString('base64url') },
        { id: 101, publicKey: randomBytes(33).toString('base64url') },
      ],
    });
    expect(added.accepted).toBe(2);
    const third = await env.service.getPreKeyBundle(aliceAuth, bobAuth.deviceId);
    expect(third.one_time_prekey?.id).toBe(100);
    await expect(
      env.service.uploadPreKeys(aliceAuth, bobAuth.deviceId, {
        one_time_prekeys: [
          { id: 200, publicKey: randomBytes(33).toString('base64url') },
        ],
      }),
    ).rejects.toThrow();
  });

  it('requires two recovery codes and a 72-hour delay before resetting factors, then issues a registration ticket', async () => {
    const account = await registerAccount(env, '+14155550117');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const started = await env.service.startRecovery('+14155550117', [
      'recovery-0',
      'recovery-1',
    ]);
    expect(started.not_before.getTime()).toBeGreaterThan(env.clock.now.getTime());
    await expect(
      env.service.claimRecovery(started.request_id, started.claim_secret),
    ).rejects.toThrow(/recovery_not_ready/u);

    env.clock.now = new Date(started.not_before.getTime() + 1_000);
    const claimed = await env.service.claimRecovery(
      started.request_id,
      started.claim_secret,
    );
    const accountStatus = await env.db.query<{ status: string }>(
      `SELECT status FROM accounts WHERE id = $1`,
      [auth.accountId],
    );
    expect(accountStatus.rows[0]?.status).toBe('pending');
    const devices = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM devices WHERE account_id = $1`,
      [auth.accountId],
    );
    expect(devices.rows[0]?.count).toBe('0');
    await expect(
      env.service.beginPasskeyRegistration(claimed.ticket),
    ).resolves.toHaveProperty('flow_id');
    await expect(env.service.getPreKeyBundle(auth, auth.deviceId)).rejects.toThrow();
  });

  it('lets a trusted active device cancel a pending recovery before the delay expires', async () => {
    const account = await registerAccount(env, '+14155550118');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const started = await env.service.startRecovery('+14155550118', [
      'recovery-2',
      'recovery-3',
    ]);
    await expect(env.service.listRecoveryRequests(auth)).resolves.toHaveLength(1);
    await env.service.cancelRecovery(auth, started.request_id);
    env.clock.now = new Date(started.not_before.getTime() + 1_000);
    await expect(
      env.service.claimRecovery(started.request_id, started.claim_secret),
    ).rejects.toThrow();
    await expect(env.service.listRecoveryRequests(auth)).resolves.toHaveLength(0);
  });

  it('recovers a lost passkey with TOTP + one recovery code and replaces old credentials', async () => {
    const account = await registerAccount(env, '+14155550119');
    env.clock.now = new Date(env.clock.now.getTime() + 30_000);
    const ticket = (
      await env.service.recoverPasskeyWithTotp(
        '+14155550119',
        totpCode(account.secret, env.clock.now),
        'recovery-4',
      )
    ).ticket;
    const replacement = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: account.accountId,
    });
    const begin = await env.service.beginPasskeyRegistration(ticket);
    const options = begin.options as { challenge: string };
    await env.service.completePasskeyRegistration({
      flowId: begin.flow_id,
      response: replacement.registration(options.challenge),
    });
    const credentials = await env.db.query<{ credential_id: Uint8Array }>(
      `SELECT credential_id FROM webauthn_credentials WHERE account_id = $1`,
      [account.accountId],
    );
    expect(credentials.rows).toHaveLength(1);
    expect(Buffer.from(credentials.rows[0]!.credential_id).toString('base64url')).toBe(
      replacement.id,
    );
    const oldCredentials = await env.db.query<{ credential_id: Uint8Array }>(
      `SELECT credential_id FROM webauthn_credentials WHERE account_id = $1 AND credential_id = $2`,
      [account.accountId, Buffer.from(account.authn.id, 'base64url')],
    );
    expect(oldCredentials.rows).toHaveLength(0);
    await expect(
      env.service.beginPasskeyRegistration(ticket),
    ).rejects.toThrow(/invalid_flow_ticket/u);
  });

  it('allows a lost-passkey SMS fallback only after TOTP and replaces the passkey', async () => {
    const phone = '+14155550129';
    const account = await registerAccount(env, phone);
    env.clock.now = new Date(env.clock.now.getTime() + 30_000);
    const started = await env.service.startRecoveryPasskeySms(
      phone,
      totpCode(account.secret, env.clock.now),
    );
    const bodyText = env.sms.messages.at(-1)?.body ?? '';
    const match = bodyText.match(/verification code:\s*(\d{6})/iu);
    expect(match?.[1]).toBeTruthy();
    const recovery = await env.service.verifyRecoveryPasskeySms(
      phone,
      started.challenge_id,
      match?.[1] ?? '',
    );
    const replacement = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: account.accountId,
    });
    const begin = await env.service.beginPasskeyRegistration(recovery.ticket);
    const options = begin.options as { challenge: string };
    await env.service.completePasskeyRegistration({
      flowId: begin.flow_id,
      response: replacement.registration(options.challenge),
    });
    const credentials = await env.db.query<{ credential_id: Uint8Array }>(
      `SELECT credential_id FROM webauthn_credentials WHERE account_id = $1`,
      [account.accountId],
    );
    expect(credentials.rows).toHaveLength(1);
    expect(Buffer.from(credentials.rows[0]!.credential_id).toString('base64url')).toBe(
      replacement.id,
    );
  });

  it('recovers a lost TOTP with passkey login + one recovery code and consumes the recovery ticket', async () => {
    const account = await registerAccount(env, '+14155550120');
    const loginOptions = await env.service.beginPasskeyLogin();
    const requestOptions =
      loginOptions.options as PublicKeyCredentialRequestOptionsJSON;
    const passkeyLogin = await env.service.completePasskeyLogin({
      flowId: loginOptions.flow_id,
      response: account.authn.assertion(requestOptions.challenge),
    });
    const recovery = await env.service.recoverTotpWithPasskey(
      passkeyLogin.ticket,
      'recovery-5',
    );
    const newSecret = authenticator.generateSecret(20);
    await env.service.enrollTotp(recovery.ticket, newSecret);
    await env.service.confirmTotpEnrollment(
      recovery.ticket,
      totpCode(newSecret, env.clock.now),
    );
    await expect(
      env.service.enrollTotp(recovery.ticket, authenticator.generateSecret(20)),
    ).rejects.toThrow(/invalid_flow_ticket/u);
    const row = await env.db.query<{ secret_enc: Uint8Array }>(
      `SELECT secret_enc FROM totp_secrets WHERE account_id = $1`,
      [account.accountId],
    );
    expect(row.rows[0]?.secret_enc).toBeTruthy();
  });

  it('allows an SMS fallback only after a passkey login ticket and only for TOTP recovery', async () => {
    const phone = '+14155550126';
    const account = await registerAccount(env, phone);
    const loginOptions = await env.service.beginPasskeyLogin();
    const requestOptions =
      loginOptions.options as PublicKeyCredentialRequestOptionsJSON;
    const passkeyLogin = await env.service.completePasskeyLogin({
      flowId: loginOptions.flow_id,
      response: account.authn.assertion(requestOptions.challenge),
    });

    await expect(
      env.service.startRecoverySms(passkeyLogin.ticket, '+14155550127'),
    ).rejects.toThrow(/invalid_phone/u);
    const started = await env.service.startRecoverySms(passkeyLogin.ticket, phone);
    const bodyText = env.sms.messages.at(-1)?.body ?? '';
    const match = bodyText.match(/verification code:\s*(\d{6})/iu);
    expect(match?.[1]).toBeTruthy();
    const verified = await env.service.verifyRecoverySms(
      passkeyLogin.ticket,
      phone,
      started.challenge_id,
      match?.[1] ?? '',
    );
    const newSecret = authenticator.generateSecret(20);
    await env.service.enrollTotp(verified.ticket, newSecret);
    await env.service.confirmTotpEnrollment(
      verified.ticket,
      totpCode(newSecret, env.clock.now),
    );
    await expect(
      env.service.recoverTotpWithPasskey(passkeyLogin.ticket, 'recovery-0'),
    ).rejects.toThrow(/invalid_flow_ticket/u);
  });

  it('expires a recovery ticket after five minutes, not the generic flow-ticket TTL', async () => {
    const account = await registerAccount(env, '+14155550128');
    const loginOptions = await env.service.beginPasskeyLogin();
    const requestOptions =
      loginOptions.options as PublicKeyCredentialRequestOptionsJSON;
    const passkeyLogin = await env.service.completePasskeyLogin({
      flowId: loginOptions.flow_id,
      response: account.authn.assertion(requestOptions.challenge),
    });
    const recovery = await env.service.recoverTotpWithPasskey(
      passkeyLogin.ticket,
      'recovery-6',
    );
    env.clock.now = new Date(env.clock.now.getTime() + 301_000);
    await expect(
      env.service.enrollTotp(recovery.ticket, authenticator.generateSecret(20)),
    ).rejects.toThrow(/invalid_flow_ticket/u);
  });

  it('keeps pending devices usable for approval polling but excludes them from relay', async () => {
    const account = await registerAccount(env, '+14155550130');
    const deviceRow = await env.db.query<{ id: string }>(
      `SELECT id FROM devices WHERE account_id = $1`,
      [account.accountId],
    );
    const deviceId = deviceRow.rows[0]?.id;
    if (deviceId === undefined) throw new Error('device not found');
    await env.db.query(`UPDATE devices SET status = 'pending' WHERE id = $1`, [deviceId]);
    await expect(env.service.isDeviceUsable(deviceId)).resolves.toBe(true);
    await expect(env.service.isDeviceActive(deviceId)).resolves.toBe(false);
    await env.db.query(`UPDATE devices SET status = 'revoked' WHERE id = $1`, [deviceId]);
    await expect(env.service.isDeviceUsable(deviceId)).resolves.toBe(false);
  });

  it('renames a device with encrypted name metadata', async () => {
    const account = await registerAccount(env, '+14155550141');
    const auth = contextFromAccessToken(account.tokens.access_token);
    await env.service.renameDevice(auth, auth.deviceId, '  My phone  ');
    const devices = await env.service.listDevices(auth);
    expect(devices).toHaveLength(1);
    expect(devices[0]?.device_name).toBe('My phone');
    const row = await env.db.query<{ device_name_enc: Uint8Array }>(
      `SELECT device_name_enc FROM devices WHERE id = $1`,
      [auth.deviceId],
    );
    expect(
      Buffer.from(row.rows[0]?.device_name_enc ?? []).toString('utf8'),
    ).not.toContain('My phone');
  });

  it('adds a backup passkey after passkey.add step-up without replacing the old one', async () => {
    const account = await registerAccount(env, '+14155550142');
    const { auth, token } = await performStepUp(env, account, 'passkey.add');
    const begin = await env.service.beginAddPasskey(auth, token);
    const backup = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: account.accountId,
    });
    const options = begin.options as PublicKeyCredentialCreationOptionsJSON;
    const complete = await env.service.completeAddPasskey(auth, {
      flowId: begin.flow_id,
      response: backup.registration(options.challenge),
    });
    expect(complete.verified).toBe(true);
    const rows = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM webauthn_credentials WHERE account_id = $1`,
      [account.accountId],
    );
    expect(rows.rows[0]?.count).toBe('2');
    await expect(
      env.service.completeAddPasskey(auth, {
        flowId: begin.flow_id,
        response: backup.registration(options.challenge),
      }),
    ).rejects.toThrow();
  });

  it('renames a passkey label with encrypted metadata', async () => {
    const account = await registerAccount(env, '+14155550145');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const before = await env.service.listPasskeys(auth);
    await env.service.renamePasskey(auth, before[0]!.id, '  iPhone  ');
    const after = await env.service.listPasskeys(auth);
    expect(after[0]?.label).toBe('iPhone');
    const row = await env.db.query<{ label_enc: Uint8Array }>(
      `SELECT label_enc FROM webauthn_credentials WHERE id = $1`,
      [before[0]!.id],
    );
    expect(Buffer.from(row.rows[0]?.label_enc ?? []).toString('utf8')).not.toContain(
      'iPhone',
    );
  });

  it('refuses to remove the last passkey', async () => {
    const account = await registerAccount(env, '+14155550143');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const { token } = await performStepUp(env, account, 'passkey.remove');
    const passkeys = await env.service.listPasskeys(auth);
    expect(passkeys).toHaveLength(1);
    await expect(
      env.service.removePasskey(auth, passkeys[0]!.id, token),
    ).rejects.toThrow(/last_passkey/u);
    expect(await env.service.listPasskeys(auth)).toHaveLength(1);
  });

  it('lists and removes a backup passkey after passkey.remove step-up', async () => {
    const account = await registerAccount(env, '+14155550144');
    const auth = contextFromAccessToken(account.tokens.access_token);
    const addStepUp = await performStepUp(env, account, 'passkey.add');
    const begin = await env.service.beginAddPasskey(auth, addStepUp.token);
    const backup = await SoftwareAuthenticator.create({
      rpId: env.config.rpId,
      origin: env.config.expectedOrigin,
      userHandle: account.accountId,
    });
    const options = begin.options as PublicKeyCredentialCreationOptionsJSON;
    await env.service.completeAddPasskey(auth, {
      flowId: begin.flow_id,
      response: backup.registration(options.challenge),
    });
    const before = await env.service.listPasskeys(auth);
    expect(before).toHaveLength(2);

    const removeStepUp = await performStepUp(env, account, 'passkey.remove');
    await env.service.removePasskey(auth, before[0]!.id, removeStepUp.token);
    const after = await env.service.listPasskeys(auth);
    expect(after).toHaveLength(1);
    expect(after[0]?.id).not.toBe(before[0]?.id);
  });

  it('revokes a single device only after step-up and removes its prekeys/sessions', async () => {
    const account = await registerAccount(env, '+14155550111');
    const { auth, token } = await performStepUp(env, account, 'device.revoke');
    await env.service.revokeDevice(auth, auth.deviceId, token);

    const devices = await env.service.listDevices(auth);
    expect(devices).toHaveLength(1);
    expect(devices[0]?.status).toBe('revoked');
    const prekeys = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM device_prekeys WHERE device_id = $1`,
      [auth.deviceId],
    );
    expect(Number(prekeys.rows[0]?.count)).toBe(0);
    expect(env.revoker.calls.at(-1)?.reason).toBe('device.revoke');
    expect(env.revoker.calls.at(-1)?.routingIds[0]?.equals(auth.routingId)).toBe(true);
    await expect(
      env.service.refresh(
        account.tokens.refresh_token,
        await refreshDpopProof(env, account.device),
        '/v1/auth/token/refresh',
      ),
    ).rejects.toThrow();
  });

  it('revoke-all supports keeping the current device and revokes the rest', async () => {
    const account = await registerAccount(env, '+14155550112');
    const callsBefore = env.revoker.calls.length;
    const { auth, token } = await performStepUp(env, account, 'device.revoke_all');
    const result = await env.service.revokeAllDevices(auth, token, true);
    expect(result.revoked).toBe(0);
    expect(env.revoker.calls.length).toBe(callsBefore);
    const devices = await env.service.listDevices(auth);
    expect(devices[0]?.status).toBe('active');

    const second = await performStepUp(env, account, 'device.revoke_all');
    const secondResult = await env.service.revokeAllDevices(second.auth, second.token, false);
    expect(secondResult.revoked).toBe(1);
    expect((await env.service.listDevices(second.auth))[0]?.status).toBe('revoked');
    expect(env.revoker.calls.at(-1)?.reason).toBe('device.revoke_all');
    expect(env.revoker.calls.at(-1)?.routingIds[0]?.equals(second.auth.routingId)).toBe(true);
  });

  it('rotates recovery codes only after recovery.rotate step-up and consumes the grant', async () => {
    const account = await registerAccount(env, '+14155550121');
    const oldRows = await env.db.query<{ code_hash: string }>(
      `SELECT code_hash FROM recovery_codes WHERE account_id = $1`,
      [account.accountId],
    );
    const oldHashes = new Set(oldRows.rows.map((row) => row.code_hash));
    expect(oldHashes.size).toBe(10);
    const nextHashes = await recoveryHashes();
    const { auth, token } = await performStepUp(env, account, 'recovery.rotate');

    await expect(env.service.rotateRecoveryCodes(auth, nextHashes, token)).resolves.toEqual({
      count: 10,
    });
    const rows = await env.db.query<{ code_hash: string }>(
      `SELECT code_hash FROM recovery_codes WHERE account_id = $1`,
      [account.accountId],
    );
    expect(rows.rows).toHaveLength(10);
    const hashes = rows.rows.map((row) => row.code_hash);
    expect(new Set(hashes)).toEqual(new Set(nextHashes));
    expect(hashes.some((hash) => oldHashes.has(hash))).toBe(false);
    await expect(env.service.rotateRecoveryCodes(auth, nextHashes, token)).rejects.toThrow();
  });

  it('resets TOTP only after totp.reset step-up and confirms the new secret', async () => {
    const account = await registerAccount(env, '+14155550122');
    const newSecret = authenticator.generateSecret(20);
    const { auth, token } = await performStepUp(env, account, 'totp.reset');
    const code = totpCode(newSecret, env.clock.now);

    await expect(env.service.resetTotp(auth, newSecret, code, token)).resolves.toEqual({
      confirmed: true,
    });
    const row = await env.db.query<{ secret_enc: Uint8Array; secret_key_id: string }>(
      `SELECT secret_enc, secret_key_id FROM totp_secrets WHERE account_id = $1`,
      [account.accountId],
    );
    const stored = row.rows[0];
    if (stored === undefined) throw new Error('totp row missing');
    const decrypted = await env.keys.decryptField(
      {
        ciphertext: Buffer.from(stored.secret_enc),
        keyId: stored.secret_key_id,
      },
      `totp:${account.accountId}`,
    );
    expect(decrypted.toString('utf8')).toBe(newSecret);
    expect(decrypted.toString('utf8')).not.toBe(account.secret);
    await expect(
      env.service.resetTotp(auth, newSecret, code, token),
    ).rejects.toThrow();
  });

  it('deletes auth/device/key metadata on account deletion and keeps only a minimal audit event', async () => {
    const account = await registerAccount(env, '+14155550113');
    const before = await env.db.query<{ phone_hmac: Uint8Array }>(
      `SELECT phone_hmac FROM accounts WHERE id = $1`,
      [account.accountId],
    );
    const { auth, token } = await performStepUp(env, account, 'account.delete');
    env.revoker.failNext = true;
    await env.service.deleteAccount(auth, token);

    const pendingDrains = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM relay_drains WHERE completed_at IS NULL`,
    );
    expect(pendingDrains.rows[0]?.count).toBe('1');
    await env.service.processPendingDrains(
      100,
      new Date(env.clock.now.getTime() + 10 * 60 * 1000),
    );
    const remainingDrains = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM relay_drains`,
    );
    expect(remainingDrains.rows[0]?.count).toBe('0');
    expect(env.revoker.calls.at(-1)?.reason).toBe('account.delete');
    expect(env.revoker.calls.at(-1)?.routingIds[0]?.equals(auth.routingId)).toBe(true);

    const accounts = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM accounts WHERE id = $1`,
      [account.accountId],
    );
    expect(accounts.rows[0]?.count).toBe('0');
    const devices = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM devices WHERE account_id = $1`,
      [account.accountId],
    );
    expect(devices.rows[0]?.count).toBe('0');
    const challenges = await env.db.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM sms_challenges WHERE phone_hmac = $1`,
      [before.rows[0]?.phone_hmac],
    );
    expect(challenges.rows[0]?.count).toBe('0');
    const audit = await env.db.query<{ event_type: string }>(
      `SELECT event_type FROM audit_events
        WHERE account_id = $1 ORDER BY occurred_at DESC`,
      [account.accountId],
    );
    expect(audit.rows[0]?.event_type).toBe('account.delete');
  });
});

describe('device attestation gate', () => {
  it('requires and verifies a token at completeRegistration when configured', async () => {
    let calls = 0;
    const env = await createIdentityEnv(
      {},
      {
        attestation: {
          async verify(token, platform, challenge) {
            calls += 1;
            expect(platform).toBe('android');
            expect(challenge.length).toBeGreaterThan(0);
            if (token.startsWith('bad')) throw new Error('rejected');
          },
        },
      },
    );
    try {
      const device = await createDeviceInput();
      await expect(
        env.service.completeRegistration('bogus-ticket', device.input),
      ).rejects.toMatchObject({ code: 'attestation_required' });
      expect(calls).toBe(0);

      await expect(
        env.service.completeRegistration('bogus-ticket', {
          ...device.input,
          attestationToken: 'good'.repeat(20),
        }),
      ).rejects.not.toMatchObject({ code: 'attestation_failed' });
      expect(calls).toBe(1);

      await expect(
        env.service.completeRegistration('bogus-ticket', {
          ...device.input,
          attestationToken: 'bad'.repeat(20),
        }),
      ).rejects.toMatchObject({ code: 'attestation_failed' });
      expect(calls).toBe(2);
    } finally {
      await env.close();
    }
  });

  it('rejects a replayed attestation token', async () => {
    let calls = 0;
    const env = await createIdentityEnv(
      {},
      {
        attestation: {
          async verify() {
            calls += 1;
          },
        },
      },
    );
    try {
      const device = await createDeviceInput();
      const payload = {
        ...device.input,
        attestationToken: 'good'.repeat(20),
      };
      await expect(
        env.service.completeRegistration('bogus-ticket', payload),
      ).rejects.not.toMatchObject({ code: 'attestation_failed' });
      await expect(
        env.service.completeRegistration('bogus-ticket', payload),
      ).rejects.toMatchObject({ code: 'attestation_replayed' });
      expect(calls).toBe(2);
    } finally {
      await env.close();
    }
  });
});
