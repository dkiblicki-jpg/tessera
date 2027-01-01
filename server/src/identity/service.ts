import { randomInt, randomUUID, randomBytes } from 'node:crypto';
import { verify as verifyArgon2 } from 'argon2';
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  jwtVerify,
  type JWK,
} from 'jose';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { z } from 'zod';
import { verifyDpopProof, type AuthContext } from '../auth.js';
import { decodeRoutingId } from '../domain.js';
import type { Sql } from '../sql.js';
import type { IdentityConfig } from './config.js';
import type { KeyService } from './kms.js';
import type { SmsSender } from './sms.js';
import type {
  DeviceApprovalInput,
  DevicePreKeyInput,
  DeviceIdentityView,
  DeviceRegistrationInput,
  DeviceView,
  IdentityServiceDeps,
  LoginTotpInput,
  PasskeyLoginInput,
  PasskeyLoginOptions,
  PasskeyLoginResult,
  PasskeyRegistrationComplete,
  PasskeyRegistrationInput,
  PasskeyView,
  PasskeyRegistrationOptions,
  PreKeyBundleView,
  PreKeyUploadInput,
  RecoveryClaimResult,
  RecoveryRequestView,
  RecoveryStartResult,
  ResolvedPreKeyBundle,
  SessionTokens,
  SmsStartResult,
  SmsVerifyResult,
  StepUpResult,
} from './types.js';
import {
  IdentityAttestationError,
  IdentityAuthError,
  IdentityConflictError,
  IdentityInputError,
  IdentityNotFoundError,
  base64urlDecode,
  base64urlEncode,
  normalizeE164,
  randomToken,
  safeEqual,
  sha256,
} from './util.js';
import type { RelayDrainReason, RelayRevoker } from './relay-revoker.js';
import { isLikelyTotpSecret, verifyTotp } from './totp.js';
import { RateLimiter } from './rate-limit.js';

interface AccountRow extends Record<string, unknown> {
  id: string;
  phone_enc: Uint8Array | null;
  phone_key_id: string | null;
  phone_hmac: Uint8Array | null;
  status: 'pending' | 'active' | 'deleting' | 'deleted';
}

interface SmsChallengeRow extends Record<string, unknown> {
  id: string;
  phone_enc: Uint8Array;
  phone_key_id: string;
  phone_hmac: Uint8Array;
  code_hmac: Uint8Array;
  attempts: number;
  expires_at: Date | string;
  consumed_at: Date | string | null;
}

interface ChallengeRow extends Record<string, unknown> {
  id: string;
  purpose: 'passkey_register' | 'passkey_login' | 'step_up';
  account_id: string | null;
  challenge: string;
  data: Record<string, unknown>;
  expires_at: Date | string;
  consumed_at: Date | string | null;
}

interface CredentialRow extends Record<string, unknown> {
  id: string;
  account_id: string;
  credential_id: Uint8Array;
  public_key: Uint8Array;
  sign_count: string | number;
  transports: string[] | null;
}

interface TotpRow extends Record<string, unknown> {
  account_id: string;
  secret_enc: Uint8Array;
  secret_key_id: string;
  confirmed_at: Date | string | null;
  last_used_step: string | number | null;
}

interface DeviceRow extends Record<string, unknown> {
  id: string;
  account_id: string;
  routing_id: Uint8Array;
  signal_device_id: number;
  registration_id: number;
  dpop_thumbprint: string;
  platform: 'android' | 'ios';
  device_name_enc: Uint8Array | null;
  device_name_key_id: string | null;
  status: 'pending' | 'active' | 'revoked';
  trusted_at: Date | string | null;
  last_seen_at: Date | string | null;
  created_at: Date | string;
}

interface RefreshRow extends Record<string, unknown> {
  id: string;
  account_id: string;
  device_id: string;
  family_id: string;
  token_hash: Uint8Array;
  dpop_thumbprint: string;
  expires_at: Date | string;
  used_at: Date | string | null;
  revoked_at: Date | string | null;
}

interface RelayDrainRow extends Record<string, unknown> {
  id: string;
  routing_ids: string[];
  reason: string;
  attempts: number;
  completed_at: Date | string | null;
}

const DEVICE_NAME_MAX = 64;
const MAX_OTK = 100;
const RECOVERY_DELAY_SECONDS = 72 * 60 * 60;
const RECOVERY_WINDOW_SECONDS = 7 * 24 * 60 * 60;
const RECOVERY_CODE_MAX = 128;
const ALLOWED_STEP_UP_ACTIONS = new Set([
  'device.approve',
  'device.revoke',
  'device.revoke_all',
  'account.delete',
  'totp.reset',
  'recovery.rotate',
  'passkey.add',
  'passkey.remove',
]);

function normalizeLocalpart(value: string): string {
  const normalized = value.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/u.test(normalized)) {
    throw new IdentityInputError('invalid_localpart');
  }
  return normalized;
}

const DpopPublicJwkSchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.string().min(1),
    y: z.string().min(1),
    d: z.undefined().optional(),
  })
  .passthrough();

const StepUpClaimsSchema = z.object({
  sub: z.string().uuid(),
  device_id: z.string().uuid(),
  action: z.string(),
  jti: z.string().min(1),
});

const AuthClaimsSchema = z.object({
  sub: z.string(),
  device_id: z.string(),
  routing_id: z.string(),
  scope: z.string(),
  cnf: z.object({ jkt: z.string() }),
});

/**
 * Account/auth vertical slice. It never receives message plaintext or message
 * keys. The only crypto secrets it handles are auth metadata protected by the
 * KeyService (KMS/HSM in production).
 */
export class IdentityService {
  private readonly now: () => Date;
  private readonly jwksPromise: Promise<ReturnType<typeof createLocalJWKSet>>;
  private readonly limiter: RateLimiter;

  private expectedOrigins(): string[] {
    return [this.deps.config.expectedOrigin, ...this.deps.config.additionalOrigins];
  }

  constructor(private readonly deps: IdentityServiceDeps) {
    this.now = deps.now ?? (() => new Date());
    this.jwksPromise = deps.keys
      .jwks()
      .then((set) => createLocalJWKSet(set as never));
    this.limiter = new RateLimiter(deps.sql, deps.keys);
  }

  // -----------------------------------------------------------------------
  // SMS / account bootstrap
  // -----------------------------------------------------------------------

  async startSms(phoneInput: string, now = this.now()): Promise<SmsStartResult> {
    const phone = normalizeE164(phoneInput);
    await this.limiter.consume('sms-start', phone, 5, 15 * 60, now);
    const phoneHmac = await this.deps.keys.hmac(Buffer.from(phone, 'utf8'), 'phone-v1');
    const challengeId = randomUUID();
    const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
    const encryptedPhone = await this.deps.keys.encryptField(
      Buffer.from(phone, 'utf8'),
      `sms:${challengeId}`,
    );
    const codeHmac = await this.deps.keys.hmac(
      Buffer.from(code, 'utf8'),
      `sms-code:${challengeId}`,
    );
    const expiresAt = new Date(now.getTime() + this.deps.config.smsCodeTtlSeconds * 1000);

    await this.deps.sql.query(
      `INSERT INTO sms_challenges
         (id, phone_enc, phone_key_id, phone_hmac, code_hmac, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        challengeId,
        encryptedPhone.ciphertext,
        encryptedPhone.keyId,
        phoneHmac,
        codeHmac,
        expiresAt,
        now,
      ],
    );

    try {
      await this.deps.sms.send({
        to: phone,
        body: `Tessera verification code: ${code}. Expires in ${Math.floor(
          this.deps.config.smsCodeTtlSeconds / 60,
        )} minutes. Do not share this code.`,
      });
    } catch {
      await this.deps.sql.query(
        `UPDATE sms_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challengeId],
      );
      throw new Error('sms_delivery_failed');
    }

    return {
      challenge_id: challengeId,
      expires_in: this.deps.config.smsCodeTtlSeconds,
    };
  }

  /**
   * Admin-only invite creation (the admin UI/CLI is the caller). The returned
   * code is shown once; only its SHA-256 hash is stored. Invite accounts have
   * no phone/SMS factor and are onboarded with passkey + TOTP + recovery codes.
   */
  async createInvite(
    localpartInput: string,
    now = this.now(),
    ttlSeconds = 24 * 60 * 60,
  ): Promise<{ code: string; expires_at: string; localpart: string }> {
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 7 * 24 * 60 * 60) {
      throw new IdentityInputError('invalid_invite_ttl');
    }
    const localpart = normalizeLocalpart(localpartInput);
    const code = randomBytes(24).toString('base64url');
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
    await this.deps.sql.query(
      `INSERT INTO registration_invites (id, code_hash, expires_at, created_at, localpart)
       VALUES ($1, $2, $3, $4, $5)`,
      [randomUUID(), sha256(code), expiresAt, now, localpart],
    );
    return { code, expires_at: expiresAt.toISOString(), localpart };
  }

  /**
   * Redeem a one-time admin invite. No SMS/phone flow is involved; the account
   * is created pending and the returned ticket continues through passkey,
   * TOTP, recovery-code enrollment and device registration.
   */
  async redeemInvite(
    code: string,
    now = this.now(),
  ): Promise<{ ticket: string; localpart: string }> {
    if (code.length < 24 || code.length > 256) {
      throw new IdentityAuthError('invalid_invite');
    }
    return this.deps.sql.transaction(async (tx) => {
      const consumed = await tx.query<{ id: string; localpart: string | null }>(
        `UPDATE registration_invites
            SET consumed_at = $1
          WHERE code_hash = $2
            AND consumed_at IS NULL
            AND expires_at > $3
          RETURNING id, localpart`,
        [now, sha256(code), now],
      );
      const invited = consumed.rows[0];
      if (invited === undefined || invited.localpart === null) {
        throw new IdentityAuthError('invalid_invite');
      }
      const existing = await tx.query<{ id: string }>(
        `SELECT id FROM accounts WHERE lower(localpart) = $1`,
        [invited.localpart],
      );
      if (existing.rows[0] !== undefined) {
        throw new IdentityConflictError('address_in_use');
      }
      const accountId = randomUUID();
      await tx.query(
        `INSERT INTO accounts (id, localpart, status, created_at)
         VALUES ($1, $2, 'pending', $3)`,
        [accountId, invited.localpart, now],
      );
      const ticket = await this.createTicket(tx, accountId, 'register', now);
      await this.audit(tx, 'registration.invite', accountId, null, 'success', {});
      return { ticket, localpart: invited.localpart };
    });
  }

  async verifySms(challengeId: string, code: string, now = this.now()): Promise<SmsVerifyResult> {
    const challenge = await this.verifySmsChallenge(challengeId, code, now);
    return this.deps.sql.transaction(async (tx) => {
      const existing = await tx.query<AccountRow>(
        `SELECT id, phone_enc, phone_key_id, phone_hmac, status
           FROM accounts WHERE phone_hmac = $1`,
        [challenge.phone_hmac],
      );

      await tx.query(
        `UPDATE sms_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );

      if (existing.rows[0]?.status === 'active') {
        return { mode: 'login_required' as const };
      }

      let account = existing.rows[0];
      if (account === undefined) {
        const inserted = await tx.query<AccountRow>(
          `INSERT INTO accounts (id, phone_enc, phone_key_id, phone_hmac, status, created_at)
           VALUES ($1, $2, $3, $4, 'pending', $5)
           RETURNING id, phone_enc, phone_key_id, phone_hmac, status`,
          [
            randomUUID(),
            challenge.phone_enc,
            challenge.phone_key_id,
            challenge.phone_hmac,
            now,
          ],
        );
        account = inserted.rows[0];
      }
      if (account === undefined) throw new IdentityAuthError('invalid_account');

      const ticket = await this.createTicket(tx, account.id, 'register', now);
      return { mode: 'registration' as const, ticket };
    });
  }

  /**
   * Lost-TOTP recovery fallback: after a successful passkey login ticket the
   * user may request an SMS to the already-registered phone. This never logs
   * in by itself; a verified SMS only opens a short recovery ticket that can
   * enroll a replacement TOTP. Normal login still requires passkey + TOTP.
   */
  async startRecoverySms(
    ticket: string,
    phoneInput: string,
    now = this.now(),
  ): Promise<SmsStartResult> {
    const { accountId } = await this.loadTicket(this.deps.sql, ticket, 'login', now);
    const phone = normalizeE164(phoneInput);
    const phoneHmac = await this.deps.keys.hmac(
      Buffer.from(phone, 'utf8'),
      'phone-v1',
    );
    const account = await this.deps.sql.query<AccountRow>(
      `SELECT id, phone_enc, phone_key_id, phone_hmac, status
         FROM accounts WHERE id = $1`,
      [accountId],
    );
    const row = account.rows[0];
    if (
      row === undefined ||
      row.status !== 'active' ||
      row.phone_hmac === null ||
      !safeEqual(phoneHmac, Buffer.from(row.phone_hmac))
    ) {
      throw new IdentityAuthError('invalid_phone');
    }
    return this.startSms(phone, now);
  }

  async verifyRecoverySms(
    ticket: string,
    phoneInput: string,
    challengeId: string,
    code: string,
    now = this.now(),
  ): Promise<{ ticket: string }> {
    const { accountId } = await this.loadTicket(this.deps.sql, ticket, 'login', now);
    const phone = normalizeE164(phoneInput);
    const phoneHmac = await this.deps.keys.hmac(
      Buffer.from(phone, 'utf8'),
      'phone-v1',
    );
    const challenge = await this.verifySmsChallenge(challengeId, code, now);
    const account = await this.deps.sql.query<AccountRow>(
      `SELECT id, phone_enc, phone_key_id, phone_hmac, status
         FROM accounts WHERE id = $1`,
      [accountId],
    );
    const row = account.rows[0];
    if (
      row === undefined ||
      row.status !== 'active' ||
      row.phone_hmac === null ||
      !safeEqual(phoneHmac, Buffer.from(row.phone_hmac)) ||
      !safeEqual(Buffer.from(challenge.phone_hmac), Buffer.from(row.phone_hmac))
    ) {
      throw new IdentityAuthError('invalid_phone');
    }
    return this.deps.sql.transaction(async (tx) => {
      await tx.query(
        `UPDATE flow_tickets SET consumed_at = $1
          WHERE token_hash = $2 AND consumed_at IS NULL`,
        [now, sha256(ticket)],
      );
      await tx.query(
        `UPDATE sms_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );
      const recoveryTicket = await this.createTicket(tx, accountId, 'recovery', now);
      await this.audit(tx, 'recovery.totp.sms', accountId, null, 'success', {});
      return { ticket: recoveryTicket };
    });
  }

  /**
   * Lost-passkey SMS fallback: TOTP is verified first, then SMS is sent to the
   * registered phone. Only after SMS verification is a recovery ticket issued
   * for replacement-passkey enrollment. No SMS-only login is possible.
   */
  async startRecoveryPasskeySms(
    phoneInput: string,
    totpCode: string,
    now = this.now(),
  ): Promise<SmsStartResult> {
    const phone = normalizeE164(phoneInput);
    await this.limiter.consume('recovery-passkey-sms', phone, 5, 15 * 60, now);
    if (!/^[0-9]{6}$/u.test(totpCode)) {
      throw new IdentityAuthError('invalid_recovery_credentials');
    }
    const phoneHmac = await this.deps.keys.hmac(
      Buffer.from(phone, 'utf8'),
      'phone-v1',
    );
    await this.deps.sql.transaction(async (tx) => {
      const account = await tx.query<{ id: string; status: string }>(
        `SELECT id, status FROM accounts WHERE phone_hmac = $1`,
        [phoneHmac],
      );
      if (account.rows[0]?.status !== 'active') {
        throw new IdentityAuthError('invalid_recovery_credentials');
      }
      if (!(await this.verifyAndAdvanceTotp(tx, account.rows[0].id, totpCode, now))) {
        throw new IdentityAuthError('invalid_recovery_credentials');
      }
    });
    return this.startSms(phone, now);
  }

  async verifyRecoveryPasskeySms(
    phoneInput: string,
    challengeId: string,
    code: string,
    now = this.now(),
  ): Promise<{ ticket: string }> {
    const phone = normalizeE164(phoneInput);
    const phoneHmac = await this.deps.keys.hmac(
      Buffer.from(phone, 'utf8'),
      'phone-v1',
    );
    const challenge = await this.verifySmsChallenge(challengeId, code, now);
    if (!safeEqual(Buffer.from(challenge.phone_hmac), phoneHmac)) {
      throw new IdentityAuthError('invalid_phone');
    }
    const account = await this.deps.sql.query<AccountRow>(
      `SELECT id, phone_enc, phone_key_id, phone_hmac, status
         FROM accounts WHERE phone_hmac = $1`,
      [challenge.phone_hmac],
    );
    const row = account.rows[0];
    if (row === undefined || row.status !== 'active') {
      throw new IdentityAuthError('invalid_recovery_credentials');
    }
    return this.deps.sql.transaction(async (tx) => {
      await tx.query(
        `UPDATE sms_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );
      const ticket = await this.createTicket(tx, row.id, 'recovery', now);
      await this.audit(tx, 'recovery.passkey.sms', row.id, null, 'success', {});
      return { ticket };
    });
  }

  private async verifySmsChallenge(
    challengeId: string,
    code: string,
    now: Date,
  ): Promise<SmsChallengeRow> {
    if (!/^[0-9]{6}$/u.test(code)) throw new IdentityAuthError('invalid_code');
    const updated = await this.deps.sql.query<SmsChallengeRow>(
      `UPDATE sms_challenges
          SET attempts = attempts + 1
        WHERE id = $1
          AND consumed_at IS NULL
          AND expires_at > $2
          AND attempts < 5
        RETURNING id, phone_enc, phone_key_id, phone_hmac, code_hmac, attempts,
                  expires_at, consumed_at`,
      [challengeId, now],
    );
    const challenge = updated.rows[0];
    if (challenge === undefined) throw new IdentityAuthError('invalid_challenge');
    await this.limiter.consume(
      'sms-verify',
      Buffer.from(challenge.phone_hmac).toString('base64url'),
      10,
      15 * 60,
      now,
    );
    const expected = await this.deps.keys.hmac(
      Buffer.from(code, 'utf8'),
      `sms-code:${challenge.id}`,
    );
    if (!safeEqual(expected, Buffer.from(challenge.code_hmac))) {
      throw new IdentityAuthError('invalid_code');
    }
    return challenge;
  }

  // -----------------------------------------------------------------------
  // Passkey + TOTP registration
  // -----------------------------------------------------------------------

  async beginPasskeyRegistration(
    ticket: string,
    now = this.now(),
  ): Promise<PasskeyRegistrationOptions> {
    return this.deps.sql.transaction(async (tx) => {
      const { accountId, purpose } = await this.loadTicketAny(
        tx,
        ticket,
        ['register', 'recovery'],
        now,
      );
      const recovery = purpose === 'recovery';
      const account = await tx.query<AccountRow>(
        `SELECT id, phone_enc, phone_key_id, phone_hmac, status
           FROM accounts WHERE id = $1`,
        [accountId],
      );
      const expectedStatus = recovery ? 'active' : 'pending';
      if (account.rows[0]?.status !== expectedStatus) {
        throw new IdentityAuthError(
          recovery ? 'account_not_active' : 'registration_not_pending',
        );
      }

      const existing = await tx.query<{ credential_id: Uint8Array }>(
        `SELECT credential_id FROM webauthn_credentials WHERE account_id = $1`,
        [accountId],
      );
      const options = await generateRegistrationOptions({
        rpName: this.deps.config.rpName,
        rpID: this.deps.config.rpId,
        userName: accountId,
        userID: new Uint8Array(uuidToBytes(accountId)),
        attestationType: 'none',
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'required',
        },
        excludeCredentials: existing.rows.map((row) => ({
          id: base64urlEncode(row.credential_id),
          transports: ['internal'],
        })),
        timeout: this.deps.config.challengeTtlSeconds * 1000,
      });
      const flowId = await this.storeChallenge(
        tx,
        'passkey_register',
        accountId,
        options.challenge,
        { recovery },
        now,
      );
      if (recovery) {
        // A recovered passkey challenge is one-shot: the recovery ticket is
        // consumed when the challenge is issued, not when the new credential
        // is eventually accepted.
        await tx.query(
          `UPDATE flow_tickets SET consumed_at = $1
            WHERE token_hash = $2 AND consumed_at IS NULL`,
          [now, sha256(ticket)],
        );
      }
      return { flow_id: flowId, options };
    });
  }

  async beginAddPasskey(
    auth: AuthContext,
    stepUpToken: string,
    now = this.now(),
  ): Promise<PasskeyRegistrationOptions> {
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(
        tx,
        stepUpToken,
        'passkey.add',
        now,
      );
      requireStepUpBinding(claims, auth);
      const existing = await tx.query<{ credential_id: Uint8Array }>(
        `SELECT credential_id FROM webauthn_credentials WHERE account_id = $1`,
        [auth.accountId],
      );
      if (existing.rows.length >= 10) {
        throw new IdentityConflictError('passkey_limit_reached');
      }
      const options = await generateRegistrationOptions({
        rpName: this.deps.config.rpName,
        rpID: this.deps.config.rpId,
        userName: auth.accountId,
        userID: new Uint8Array(uuidToBytes(auth.accountId)),
        attestationType: 'none',
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'required',
        },
        excludeCredentials: existing.rows.map((row) => ({
          id: base64urlEncode(row.credential_id),
          transports: ['internal'],
        })),
        timeout: this.deps.config.challengeTtlSeconds * 1000,
      });
      const flowId = await this.storeChallenge(
        tx,
        'passkey_register',
        auth.accountId,
        options.challenge,
        { addPasskey: true },
        now,
      );
      return { flow_id: flowId, options };
    });
  }

  async completeAddPasskey(
    auth: AuthContext,
    input: PasskeyRegistrationInput,
    now = this.now(),
  ): Promise<PasskeyRegistrationComplete> {
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const challenge = await this.loadChallenge(
        tx,
        input.flowId,
        'passkey_register',
        now,
      );
      if (
        challenge.account_id !== auth.accountId ||
        challenge.data.addPasskey !== true
      ) {
        throw new IdentityAuthError('invalid_challenge');
      }
      let verified;
      try {
        verified = await verifyRegistrationResponse({
          response: input.response as RegistrationResponseJSON,
          expectedChallenge: challenge.challenge,
          expectedOrigin: this.expectedOrigins(),
          expectedRPID: this.deps.config.rpId,
          requireUserPresence: true,
          requireUserVerification: true,
        });
      } catch {
        throw new IdentityAuthError('passkey_verification_failed');
      }
      if (!verified.verified) throw new IdentityAuthError('passkey_verification_failed');
      const info = verified.registrationInfo;
      const credential = info.credential;
      const credentialId = base64urlDecode(credential.id);
      const duplicate = await tx.query<{ id: string }>(
        `SELECT id FROM webauthn_credentials WHERE credential_id = $1`,
        [credentialId],
      );
      if (duplicate.rows[0] !== undefined) {
        throw new IdentityConflictError('passkey_already_registered');
      }
      const count = await tx.query<{ count: string }>(
        `SELECT count(*)::text AS count FROM webauthn_credentials WHERE account_id = $1`,
        [auth.accountId],
      );
      if (Number(count.rows[0]?.count ?? '0') >= 10) {
        throw new IdentityConflictError('passkey_limit_reached');
      }
      await tx.query(
        `INSERT INTO webauthn_credentials
           (id, account_id, credential_id, public_key, sign_count, transports,
            aaguid, device_type, backed_up, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10)`,
        [
          randomUUID(),
          auth.accountId,
          credentialId,
          Buffer.from(credential.publicKey),
          credential.counter,
          JSON.stringify(credential.transports ?? []),
          aaguidBytes(info.aaguid),
          info.credentialDeviceType,
          info.credentialBackedUp,
          now,
        ],
      );
      await tx.query(
        `UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );
      await this.audit(
        tx,
        'account.passkey.add',
        auth.accountId,
        auth.deviceId,
        'success',
        {},
      );
      return { credential_id: credential.id, verified: true };
    });
  }

  async listPasskeys(auth: AuthContext): Promise<PasskeyView[]> {
    const result = await this.deps.sql.query<{
      id: string;
      label_enc: Uint8Array | null;
      label_key_id: string | null;
      created_at: Date | string;
      last_used_at: Date | string | null;
      backed_up: boolean | null;
      device_type: string | null;
      transports: string[] | null;
    }>(
      `SELECT id, label_enc, label_key_id, created_at, last_used_at, backed_up,
              device_type, transports
         FROM webauthn_credentials
        WHERE account_id = $1
        ORDER BY created_at ASC`,
      [auth.accountId],
    );
    const views: PasskeyView[] = [];
    for (const row of result.rows) {
      let label: string | null = null;
      if (row.label_enc !== null && row.label_key_id !== null) {
        try {
          label = (
            await this.deps.keys.decryptField(
              {
                ciphertext: Buffer.from(row.label_enc),
                keyId: row.label_key_id,
              },
              `passkey-label:${auth.accountId}:${row.id}`,
            )
          ).toString('utf8');
        } catch {
          label = null;
        }
      }
      views.push({
        id: row.id,
        label,
        created_at: new Date(row.created_at).toISOString(),
        last_used_at:
          row.last_used_at === null
            ? null
            : new Date(row.last_used_at).toISOString(),
        backed_up: row.backed_up,
        device_type: row.device_type,
        transports: row.transports ?? [],
      });
    }
    return views;
  }

  async renamePasskey(
    auth: AuthContext,
    passkeyId: string,
    label: string,
    now = this.now(),
  ): Promise<void> {
    const trimmed = label.trim();
    if (trimmed.length === 0 || trimmed.length > 64) {
      throw new IdentityInputError('invalid_passkey_label');
    }
    const encrypted = await this.deps.keys.encryptField(
      Buffer.from(trimmed, 'utf8'),
      `passkey-label:${auth.accountId}:${passkeyId}`,
    );
    await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const target = await tx.query<{ id: string }>(
        `SELECT id FROM webauthn_credentials WHERE id = $1 AND account_id = $2`,
        [passkeyId, auth.accountId],
      );
      if (target.rows[0] === undefined) {
        throw new IdentityNotFoundError('passkey_not_found');
      }
      await tx.query(
        `UPDATE webauthn_credentials
            SET label_enc = $1, label_key_id = $2
          WHERE id = $3 AND account_id = $4`,
        [encrypted.ciphertext, encrypted.keyId, passkeyId, auth.accountId],
      );
      await this.audit(
        tx,
        'account.passkey.rename',
        auth.accountId,
        auth.deviceId,
        'success',
        {},
      );
    });
  }

  async removePasskey(
    auth: AuthContext,
    passkeyId: string,
    stepUpToken: string,
    now = this.now(),
  ): Promise<void> {
    await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(
        tx,
        stepUpToken,
        'passkey.remove',
        now,
      );
      requireStepUpBinding(claims, auth);
      const target = await tx.query<{ id: string }>(
        `SELECT id FROM webauthn_credentials WHERE id = $1 AND account_id = $2`,
        [passkeyId, auth.accountId],
      );
      if (target.rows[0] === undefined) {
        throw new IdentityNotFoundError('passkey_not_found');
      }
      const count = await tx.query<{ count: string }>(
        `SELECT count(*)::text AS count FROM webauthn_credentials WHERE account_id = $1`,
        [auth.accountId],
      );
      if (Number(count.rows[0]?.count ?? '0') <= 1) {
        throw new IdentityConflictError('last_passkey');
      }
      await tx.query(
        `DELETE FROM webauthn_credentials WHERE id = $1 AND account_id = $2`,
        [passkeyId, auth.accountId],
      );
      await this.audit(
        tx,
        'account.passkey.remove',
        auth.accountId,
        auth.deviceId,
        'success',
        {},
      );
    });
  }

  async completePasskeyRegistration(
    input: PasskeyRegistrationInput,
    now = this.now(),
  ): Promise<PasskeyRegistrationComplete> {
    return this.deps.sql.transaction(async (tx) => {
      const challenge = await this.loadChallenge(
        tx,
        input.flowId,
        'passkey_register',
        now,
      );
      if (challenge.account_id === null) throw new IdentityAuthError('invalid_challenge');
      const recovery = challenge.data.recovery === true;
      const account = await tx.query<{ status: string }>(
        `SELECT status FROM accounts WHERE id = $1`,
        [challenge.account_id],
      );
      const expectedStatus = recovery ? 'active' : 'pending';
      if (account.rows[0]?.status !== expectedStatus) {
        throw new IdentityAuthError(
          recovery ? 'account_not_active' : 'registration_not_pending',
        );
      }

      let verified;
      try {
        verified = await verifyRegistrationResponse({
          response: input.response as RegistrationResponseJSON,
          expectedChallenge: challenge.challenge,
          expectedOrigin: this.expectedOrigins(),
          expectedRPID: this.deps.config.rpId,
          requireUserPresence: true,
          requireUserVerification: true,
        });
      } catch {
        throw new IdentityAuthError('passkey_verification_failed');
      }
      if (!verified.verified) throw new IdentityAuthError('passkey_verification_failed');

      const info = verified.registrationInfo;
      const credential = info.credential;
      const credentialId = base64urlDecode(credential.id);
      const aaguid = aaguidBytes(info.aaguid);
      if (recovery) {
        // Passkey recovery replaces all old authenticators. This makes a lost
        // or compromised authenticator unusable once the new one is enrolled.
        await tx.query(
          `DELETE FROM webauthn_credentials WHERE account_id = $1`,
          [challenge.account_id],
        );
      }
      await tx.query(
        `INSERT INTO webauthn_credentials
           (id, account_id, credential_id, public_key, sign_count, transports,
            aaguid, device_type, backed_up, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10)`,
        [
          randomUUID(),
          challenge.account_id,
          credentialId,
          Buffer.from(credential.publicKey),
          credential.counter,
          JSON.stringify(credential.transports ?? []),
          aaguid,
          info.credentialDeviceType,
          info.credentialBackedUp,
          now,
        ],
      );
      await tx.query(
        `UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );
      return { credential_id: credential.id, verified: true };
    });
  }

  async enrollTotp(
    ticket: string,
    secretBase32: string,
    now = this.now(),
  ): Promise<{ confirmed: false }> {
    if (!isLikelyTotpSecret(secretBase32)) {
      throw new IdentityInputError('invalid_totp_secret');
    }
    return this.deps.sql.transaction(async (tx) => {
      const { accountId, purpose } = await this.loadTicketAny(
        tx,
        ticket,
        ['register', 'recovery'],
        now,
      );
      const recovery = purpose === 'recovery';
      const account = await tx.query<{ status: string }>(
        `SELECT status FROM accounts WHERE id = $1`,
        [accountId],
      );
      const expectedStatus = recovery ? 'active' : 'pending';
      if (account.rows[0]?.status !== expectedStatus) {
        throw new IdentityAuthError(
          recovery ? 'account_not_active' : 'registration_not_pending',
        );
      }
      const existing = await tx.query<TotpRow>(
        `SELECT account_id, secret_enc, secret_key_id, confirmed_at, last_used_step
           FROM totp_secrets WHERE account_id = $1`,
        [accountId],
      );
      if (
        !recovery &&
        existing.rows[0]?.confirmed_at !== null &&
        existing.rows[0] !== undefined
      ) {
        throw new IdentityConflictError('totp_already_confirmed');
      }

      const encrypted = await this.deps.keys.encryptField(
        Buffer.from(secretBase32, 'utf8'),
        `totp:${accountId}`,
      );
      await tx.query(
        `INSERT INTO totp_secrets
           (account_id, secret_enc, secret_key_id, confirmed_at, last_used_step, created_at)
         VALUES ($1, $2, $3, NULL, NULL, $4)
         ON CONFLICT (account_id) DO UPDATE
           SET secret_enc = EXCLUDED.secret_enc,
               secret_key_id = EXCLUDED.secret_key_id,
               confirmed_at = NULL,
               last_used_step = NULL`,
        [accountId, encrypted.ciphertext, encrypted.keyId, now],
      );
      return { confirmed: false as const };
    });
  }

  async confirmTotpEnrollment(
    ticket: string,
    code: string,
    now = this.now(),
  ): Promise<{ confirmed: true }> {
    return this.deps.sql.transaction(async (tx) => {
      const { accountId, purpose } = await this.loadTicketAny(
        tx,
        ticket,
        ['register', 'recovery'],
        now,
      );
      const recovery = purpose === 'recovery';
      if (recovery) {
        const account = await tx.query<{ status: string }>(
          `SELECT status FROM accounts WHERE id = $1`,
          [accountId],
        );
        if (account.rows[0]?.status !== 'active') {
          throw new IdentityAuthError('account_not_active');
        }
      }
      const row = await tx.query<TotpRow>(
        `SELECT account_id, secret_enc, secret_key_id, confirmed_at, last_used_step
           FROM totp_secrets WHERE account_id = $1`,
        [accountId],
      );
      const totp = row.rows[0];
      if (totp === undefined || totp.confirmed_at !== null) {
        throw new IdentityAuthError('totp_not_pending');
      }
      const secret = (
        await this.deps.keys.decryptField(
          { ciphertext: Buffer.from(totp.secret_enc), keyId: totp.secret_key_id },
          `totp:${accountId}`,
        )
      ).toString('utf8');
      const result = verifyTotp(code, secret, now, null);
      if (!result.valid || result.matchedStep === undefined) {
        throw new IdentityAuthError('invalid_totp');
      }
      const updated = await tx.query<{ account_id: string }>(
        `UPDATE totp_secrets
            SET confirmed_at = $1, last_used_step = $2
          WHERE account_id = $3 AND confirmed_at IS NULL
          RETURNING account_id`,
        [now, result.matchedStep, accountId],
      );
      if (updated.rows.length === 0) throw new IdentityAuthError('totp_not_pending');
      if (recovery) {
        await tx.query(
          `UPDATE flow_tickets SET consumed_at = $1
            WHERE token_hash = $2 AND consumed_at IS NULL`,
          [now, sha256(ticket)],
        );
      }
      return { confirmed: true as const };
    });
  }

  async storeRecoveryCodes(
    ticket: string,
    codeHashes: string[],
    now = this.now(),
  ): Promise<{ count: number }> {
    if (
      codeHashes.length !== 10 ||
      new Set(codeHashes).size !== codeHashes.length ||
      codeHashes.some((hash) => !hash.startsWith('$argon2id$'))
    ) {
      throw new IdentityInputError('invalid_recovery_codes');
    }
    return this.deps.sql.transaction(async (tx) => {
      const { accountId } = await this.loadTicket(tx, ticket, 'register', now);
      await tx.query(`DELETE FROM recovery_codes WHERE account_id = $1`, [accountId]);
      for (const hash of codeHashes) {
        await tx.query(
          `INSERT INTO recovery_codes (id, account_id, code_hash, created_at)
           VALUES ($1, $2, $3, $4)`,
          [randomUUID(), accountId, hash, now],
        );
      }
      return { count: codeHashes.length };
    });
  }

  /**
   * Replaces the TOTP secret after a passkey + current-TOTP step-up. The new
   * secret must be confirmed with a valid code before the old one is lost.
   */
  async resetTotp(
    auth: AuthContext,
    secretBase32: string,
    code: string,
    stepUpToken: string,
    now = this.now(),
  ): Promise<{ confirmed: true }> {
    if (!isLikelyTotpSecret(secretBase32)) {
      throw new IdentityInputError('invalid_totp_secret');
    }
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(tx, stepUpToken, 'totp.reset', now);
      requireStepUpBinding(claims, auth);
      const result = verifyTotp(code, secretBase32, now, null);
      if (!result.valid || result.matchedStep === undefined) {
        throw new IdentityAuthError('invalid_totp');
      }
      const encrypted = await this.deps.keys.encryptField(
        Buffer.from(secretBase32, 'utf8'),
        `totp:${auth.accountId}`,
      );
      await tx.query(
        `INSERT INTO totp_secrets
           (account_id, secret_enc, secret_key_id, confirmed_at, last_used_step, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (account_id) DO UPDATE
           SET secret_enc = EXCLUDED.secret_enc,
               secret_key_id = EXCLUDED.secret_key_id,
               confirmed_at = EXCLUDED.confirmed_at,
               last_used_step = EXCLUDED.last_used_step`,
        [
          auth.accountId,
          encrypted.ciphertext,
          encrypted.keyId,
          now,
          result.matchedStep,
          now,
        ],
      );
      await this.audit(
        tx,
        'account.totp.reset',
        auth.accountId,
        auth.deviceId,
        'success',
        {},
      );
      return { confirmed: true as const };
    });
  }

  /**
   * Replaces all recovery codes after a step-up (passkey + TOTP). Old codes
   * are deleted atomically; the step-up grant is consumed once.
   */
  async rotateRecoveryCodes(
    auth: AuthContext,
    codeHashes: string[],
    stepUpToken: string,
    now = this.now(),
  ): Promise<{ count: number }> {
    if (
      codeHashes.length !== 10 ||
      new Set(codeHashes).size !== codeHashes.length ||
      codeHashes.some((hash) => !hash.startsWith('$argon2id$'))
    ) {
      throw new IdentityInputError('invalid_recovery_codes');
    }
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(
        tx,
        stepUpToken,
        'recovery.rotate',
        now,
      );
      requireStepUpBinding(claims, auth);
      await tx.query(`DELETE FROM recovery_codes WHERE account_id = $1`, [auth.accountId]);
      for (const hash of codeHashes) {
        await tx.query(
          `INSERT INTO recovery_codes (id, account_id, code_hash, created_at)
           VALUES ($1, $2, $3, $4)`,
          [randomUUID(), auth.accountId, hash, now],
        );
      }
      await this.audit(
        tx,
        'account.recovery_codes.rotate',
        auth.accountId,
        auth.deviceId,
        'success',
        { count: codeHashes.length },
      );
      return { count: codeHashes.length };
    });
  }

  /**
   * Start a delayed full-account recovery. Two unused one-time recovery codes
   * and the phone are required. No factor is removed until the 72-hour delay
   * expires and claim() succeeds; a trusted active device can cancel.
   */
  async startRecovery(
    phoneInput: string,
    codes: readonly string[],
    now = this.now(),
  ): Promise<RecoveryStartResult> {
    const phone = normalizeE164(phoneInput);
    await this.limiter.consume('recovery-start', phone, 5, 24 * 60 * 60, now);
    if (
      codes.length !== 2 ||
      new Set(codes).size !== 2 ||
      codes.some(
        (code) =>
          code.length < 8 ||
          code.length > RECOVERY_CODE_MAX ||
          /[\s\u0000-\u001f]/u.test(code),
      )
    ) {
      throw new IdentityInputError('invalid_recovery_codes');
    }
    const phoneHmac = await this.deps.keys.hmac(
      Buffer.from(phone, 'utf8'),
      'phone-v1',
    );
    const account = await this.deps.sql.query<{ id: string; status: string }>(
      `SELECT id, status FROM accounts WHERE phone_hmac = $1`,
      [phoneHmac],
    );
    if (account.rows[0]?.status !== 'active') {
      throw new IdentityAuthError('invalid_recovery_codes');
    }
    const accountId = account.rows[0].id;
    const unused = await this.deps.sql.query<{
      id: string;
      code_hash: string;
    }>(
      `SELECT id, code_hash FROM recovery_codes
        WHERE account_id = $1 AND used_at IS NULL`,
      [accountId],
    );
    const matched: string[] = [];
    for (const code of codes) {
      let match: string | undefined;
      for (const row of unused.rows) {
        if (matched.includes(row.id)) continue;
        try {
          if (await verifyArgon2(row.code_hash, code)) {
            match = row.id;
            break;
          }
        } catch {
          // A corrupt hash is treated as a non-match; never log the code.
        }
      }
      if (match === undefined) throw new IdentityAuthError('invalid_recovery_codes');
      matched.push(match);
    }
    if (matched.length !== 2) throw new IdentityAuthError('invalid_recovery_codes');

    const claimSecret = randomBytes(32).toString('base64url');
    const requestId = randomUUID();
    const notBefore = new Date(now.getTime() + RECOVERY_DELAY_SECONDS * 1000);
    const expiresAt = new Date(now.getTime() + RECOVERY_WINDOW_SECONDS * 1000);
    await this.deps.sql.transaction(async (tx) => {
      const current = await tx.query<{ status: string }>(
        `SELECT status FROM accounts WHERE id = $1 FOR UPDATE`,
        [accountId],
      );
      if (current.rows[0]?.status !== 'active') {
        throw new IdentityAuthError('invalid_recovery_codes');
      }
      const marked = await tx.query<{ id: string }>(
        `UPDATE recovery_codes SET used_at = $1
          WHERE account_id = $2 AND used_at IS NULL AND id = ANY($3::uuid[])
          RETURNING id`,
        [now, accountId, matched],
      );
      if (marked.rows.length !== 2) {
        throw new IdentityAuthError('invalid_recovery_codes');
      }
      await tx.query(
        `INSERT INTO recovery_requests
           (id, account_id, secret_hash, status, requested_at, not_before, expires_at)
         VALUES ($1, $2, $3, 'pending', $4, $5, $6)`,
        [requestId, accountId, sha256(claimSecret), now, notBefore, expiresAt],
      );
      await this.audit(tx, 'recovery.request', accountId, null, 'success', {});
    });
    this.notifyRecovery(phone, 'started');
    return {
      request_id: requestId,
      claim_secret: claimSecret,
      not_before: notBefore,
      expires_at: expiresAt,
    };
  }

  /**
   * Lost passkey: TOTP + one recovery code issues a short-lived recovery
   * ticket. That ticket can enroll one replacement passkey; old credentials
   * are removed when the replacement is accepted.
   */
  async recoverPasskeyWithTotp(
    phoneInput: string,
    totpCode: string,
    recoveryCode: string,
    now = this.now(),
  ): Promise<{ ticket: string }> {
    const phone = normalizeE164(phoneInput);
    await this.limiter.consume('recovery-passkey', phone, 5, 15 * 60, now);
    if (
      !/^[0-9]{6}$/u.test(totpCode) ||
      recoveryCode.length < 8 ||
      recoveryCode.length > RECOVERY_CODE_MAX ||
      /[\s\u0000-\u001f]/u.test(recoveryCode)
    ) {
      throw new IdentityAuthError('invalid_recovery_credentials');
    }
    const phoneHmac = await this.deps.keys.hmac(
      Buffer.from(phone, 'utf8'),
      'phone-v1',
    );
    const issued = await this.deps.sql.transaction(async (tx) => {
      const account = await tx.query<{ id: string; status: string }>(
        `SELECT id, status FROM accounts WHERE phone_hmac = $1`,
        [phoneHmac],
      );
      if (account.rows[0]?.status !== 'active') {
        throw new IdentityAuthError('invalid_recovery_credentials');
      }
      const accountId = account.rows[0].id;
      if (!(await this.verifyAndAdvanceTotp(tx, accountId, totpCode, now))) {
        throw new IdentityAuthError('invalid_recovery_credentials');
      }
      if (!(await this.consumeRecoveryCode(tx, accountId, recoveryCode, now))) {
        throw new IdentityAuthError('invalid_recovery_credentials');
      }
      const ticket = await this.createTicket(tx, accountId, 'recovery', now);
      await this.audit(tx, 'recovery.passkey', accountId, null, 'success', {});
      return ticket;
    });
    this.notifyRecovery(phone, 'passkey');
    return { ticket: issued };
  }

  /**
   * Lost TOTP: a passkey assertion login ticket + one recovery code issues a
   * short-lived recovery ticket. The login ticket is consumed only on success.
   */
  async recoverTotpWithPasskey(
    loginTicket: string,
    recoveryCode: string,
    now = this.now(),
  ): Promise<{ ticket: string }> {
    await this.limiter.consume(
      'recovery-totp',
      sha256(loginTicket).toString('base64url'),
      10,
      15 * 60,
      now,
    );
    if (
      recoveryCode.length < 8 ||
      recoveryCode.length > RECOVERY_CODE_MAX ||
      /[\s\u0000-\u001f]/u.test(recoveryCode)
    ) {
      throw new IdentityAuthError('invalid_recovery_credentials');
    }
    return this.deps.sql.transaction(async (tx) => {
      const { accountId } = await this.loadTicket(tx, loginTicket, 'login', now);
      const account = await tx.query<{ status: string }>(
        `SELECT status FROM accounts WHERE id = $1`,
        [accountId],
      );
      if (account.rows[0]?.status !== 'active') {
        throw new IdentityAuthError('account_not_active');
      }
      if (!(await this.consumeRecoveryCode(tx, accountId, recoveryCode, now))) {
        throw new IdentityAuthError('invalid_recovery_credentials');
      }
      await tx.query(
        `UPDATE flow_tickets SET consumed_at = $1
          WHERE token_hash = $2 AND consumed_at IS NULL`,
        [now, sha256(loginTicket)],
      );
      const ticket = await this.createTicket(tx, accountId, 'recovery', now);
      await this.audit(tx, 'recovery.totp', accountId, null, 'success', {});
      return { ticket };
    });
  }

  private async verifyAndAdvanceTotp(
    tx: Sql,
    accountId: string,
    code: string,
    now: Date,
  ): Promise<boolean> {
    const row = await tx.query<TotpRow>(
      `SELECT account_id, secret_enc, secret_key_id, confirmed_at, last_used_step
         FROM totp_secrets WHERE account_id = $1`,
      [accountId],
    );
    const totp = row.rows[0];
    if (totp === undefined || totp.confirmed_at === null) return false;
    const secret = (
      await this.deps.keys.decryptField(
        { ciphertext: Buffer.from(totp.secret_enc), keyId: totp.secret_key_id },
        `totp:${accountId}`,
      )
    ).toString('utf8');
    const lastUsed =
      totp.last_used_step === null ? null : Number(totp.last_used_step);
    const result = verifyTotp(code, secret, now, lastUsed);
    if (!result.valid || result.matchedStep === undefined) return false;
    const updated = await tx.query<{ account_id: string }>(
      `UPDATE totp_secrets
          SET last_used_step = $1
        WHERE account_id = $2
          AND (last_used_step IS NULL OR last_used_step < $1)
        RETURNING account_id`,
      [result.matchedStep, accountId],
    );
    return updated.rows.length > 0;
  }

  private async consumeRecoveryCode(
    tx: Sql,
    accountId: string,
    code: string,
    now: Date,
  ): Promise<boolean> {
    const rows = await tx.query<{ id: string; code_hash: string }>(
      `SELECT id, code_hash FROM recovery_codes
        WHERE account_id = $1 AND used_at IS NULL`,
      [accountId],
    );
    for (const row of rows.rows) {
      try {
        if (!(await verifyArgon2(row.code_hash, code))) continue;
      } catch {
        continue;
      }
      const used = await tx.query<{ id: string }>(
        `UPDATE recovery_codes SET used_at = $1
          WHERE id = $2 AND account_id = $3 AND used_at IS NULL
          RETURNING id`,
        [now, row.id, accountId],
      );
      return used.rows.length > 0;
    }
    return false;
  }

  async listRecoveryRequests(
    auth: AuthContext,
    now = this.now(),
  ): Promise<RecoveryRequestView[]> {
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const result = await tx.query<{
        id: string;
        requested_at: Date | string;
        not_before: Date | string;
        expires_at: Date | string;
      }>(
        `SELECT id, requested_at, not_before, expires_at
           FROM recovery_requests
          WHERE account_id = $1 AND status = 'pending' AND expires_at > $2
          ORDER BY requested_at DESC`,
        [auth.accountId, now],
      );
      return result.rows.map((row) => ({
        request_id: row.id,
        requested_at: new Date(row.requested_at),
        not_before: new Date(row.not_before),
        expires_at: new Date(row.expires_at),
      }));
    });
  }

  async cancelRecovery(
    auth: AuthContext,
    requestId: string,
    now = this.now(),
  ): Promise<void> {
    await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const updated = await tx.query<{ id: string }>(
        `UPDATE recovery_requests
            SET status = 'cancelled', cancelled_at = $1
          WHERE id = $2 AND account_id = $3 AND status = 'pending'
          RETURNING id`,
        [now, requestId, auth.accountId],
      );
      if (updated.rows.length === 0) {
        throw new IdentityNotFoundError('recovery_request_not_found');
      }
      await this.audit(
        tx,
        'recovery.cancel',
        auth.accountId,
        auth.deviceId,
        'success',
        {},
      );
    });
  }

  async claimRecovery(
    requestId: string,
    claimSecret: string,
    now = this.now(),
  ): Promise<RecoveryClaimResult> {
    await this.limiter.consume('recovery-claim', requestId, 10, 15 * 60, now);
    if (claimSecret.length < 16 || claimSecret.length > 256) {
      throw new IdentityAuthError('invalid_recovery_request');
    }
    const request = await this.deps.sql.query<{
      id: string;
      account_id: string;
      secret_hash: Uint8Array;
      status: string;
      not_before: Date | string;
      expires_at: Date | string;
    }>(
      `SELECT id, account_id, secret_hash, status, not_before, expires_at
         FROM recovery_requests WHERE id = $1`,
      [requestId],
    );
    const row = request.rows[0];
    if (
      row === undefined ||
      row.status !== 'pending' ||
      !safeEqual(sha256(claimSecret), Buffer.from(row.secret_hash))
    ) {
      throw new IdentityAuthError('invalid_recovery_request');
    }
    if (new Date(row.not_before).getTime() > now.getTime()) {
      throw new IdentityAuthError('recovery_not_ready');
    }
    if (new Date(row.expires_at).getTime() <= now.getTime()) {
      throw new IdentityAuthError('invalid_recovery_request');
    }

    const claimed = await this.deps.sql.transaction(async (tx) => {
      const locked = await tx.query<{
        id: string;
        account_id: string;
        secret_hash: Uint8Array;
        status: string;
        not_before: Date | string;
        expires_at: Date | string;
      }>(
        `SELECT id, account_id, secret_hash, status, not_before, expires_at
           FROM recovery_requests WHERE id = $1 FOR UPDATE`,
        [requestId],
      );
      const lockedRow = locked.rows[0];
      if (
        lockedRow === undefined ||
        lockedRow.status !== 'pending' ||
        !safeEqual(sha256(claimSecret), Buffer.from(lockedRow.secret_hash)) ||
        new Date(lockedRow.not_before).getTime() > now.getTime() ||
        new Date(lockedRow.expires_at).getTime() <= now.getTime()
      ) {
        throw new IdentityAuthError('invalid_recovery_request');
      }
      const account = await tx.query<AccountRow>(
        `SELECT id, phone_enc, phone_key_id, phone_hmac, status
           FROM accounts WHERE id = $1 FOR UPDATE`,
        [lockedRow.account_id],
      );
      const current = account.rows[0];
      if (current === undefined || current.status !== 'active') {
        throw new IdentityAuthError('invalid_recovery_request');
      }
      const devices = await tx.query<{ routing_id: Uint8Array }>(
        `SELECT routing_id FROM devices
          WHERE account_id = $1 AND status <> 'revoked'`,
        [current.id],
      );
      await tx.query(
        `UPDATE refresh_sessions SET revoked_at = $1
          WHERE account_id = $2 AND revoked_at IS NULL`,
        [now, current.id],
      );
      await tx.query(
        `DELETE FROM device_prekeys
          WHERE device_id IN (SELECT id FROM devices WHERE account_id = $1)`,
        [current.id],
      );
      await tx.query(`DELETE FROM push_tokens WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM webauthn_credentials WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM totp_secrets WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM recovery_codes WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM auth_challenges WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM flow_tickets WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM step_up_grants WHERE account_id = $1`, [current.id]);
      await tx.query(`DELETE FROM sms_challenges WHERE phone_hmac = $1`, [current.phone_hmac]);
      // A recovery is a full identity reset: remove old device rows and their
      // unique signal_device_id values after their envelopes are queued for
      // draining. Audit events retain only the event and device id reference.
      await tx.query(`DELETE FROM devices WHERE account_id = $1`, [current.id]);
      await tx.query(
        `UPDATE accounts SET status = 'pending', activated_at = NULL WHERE id = $1`,
        [current.id],
      );
      await tx.query(
        `UPDATE recovery_requests
            SET status = 'claimed', claimed_at = $1
          WHERE id = $2`,
        [now, requestId],
      );
      await tx.query(
        `UPDATE recovery_requests
            SET status = 'cancelled', cancelled_at = $1
          WHERE account_id = $2 AND status = 'pending' AND id <> $3`,
        [now, current.id, requestId],
      );
      const ticket = await this.createTicket(tx, current.id, 'register', now);
      const drainId = await this.enqueueRelayDrain(
        tx,
        devices.rows.map((device) => Buffer.from(device.routing_id)),
        'recovery.reset',
        now,
      );
      await this.audit(
        tx,
        'recovery.claim',
        current.id,
        null,
        'success',
        { revoked_devices: devices.rows.length },
      );
      return { ticket, drainId };
    });
    if (claimed.drainId !== null) await this.processDrainById(claimed.drainId, now);
    return { ticket: claimed.ticket };
  }

  private notifyRecovery(
    phone: string,
    phase: 'started' | 'claimed' | 'passkey',
  ): void {
    const body =
      phase === 'started'
        ? 'Tessera account recovery was requested. If this was not you, cancel it from a trusted device within 72 hours.'
        : phase === 'passkey'
          ? 'Tessera passkey recovery was authorized with TOTP and a recovery code. If this was not you, contact support and revoke devices.'
          : 'Tessera account recovery claimed. All devices were signed out. Register your factors again.';
    void this.deps.sms.send({ to: phone, body }).catch(() => {});
  }

  async completeRegistration(
    ticket: string,
    device: DeviceRegistrationInput,
    now = this.now(),
  ): Promise<SessionTokens> {
    await this.verifyAttestation(device.attestationToken, device.platform, ticket, now);
    return this.deps.sql.transaction(async (tx) => {
      const { accountId } = await this.loadTicket(tx, ticket, 'register', now);
      const account = await tx.query<AccountRow>(
        `SELECT id, phone_enc, phone_key_id, phone_hmac, status
           FROM accounts WHERE id = $1`,
        [accountId],
      );
      if (account.rows[0]?.status !== 'pending') {
        throw new IdentityAuthError('registration_not_pending');
      }

      const credentials = await tx.query<{ count: string }>(
        `SELECT count(*)::text AS count
           FROM webauthn_credentials WHERE account_id = $1`,
        [accountId],
      );
      const totp = await tx.query<{ count: string }>(
        `SELECT count(*)::text AS count
           FROM totp_secrets WHERE account_id = $1 AND confirmed_at IS NOT NULL`,
        [accountId],
      );
      const recovery = await tx.query<{ count: string }>(
        `SELECT count(*)::text AS count
           FROM recovery_codes WHERE account_id = $1`,
        [accountId],
      );
      if (
        Number(credentials.rows[0]?.count ?? '0') < 1 ||
        Number(totp.rows[0]?.count ?? '0') < 1 ||
        Number(recovery.rows[0]?.count ?? '0') < 10
      ) {
        throw new IdentityAuthError('registration_incomplete');
      }

      const registered = await this.registerDevice(
        tx,
        accountId,
        device,
        'active',
        now,
      );
      await tx.query(
        `UPDATE accounts SET status = 'active', activated_at = $1 WHERE id = $2`,
        [now, accountId],
      );
      await tx.query(
        `UPDATE flow_tickets SET consumed_at = $1
          WHERE token_hash = $2 AND consumed_at IS NULL`,
        [now, sha256(ticket)],
      );
      return this.issueTokens(tx, accountId, registered, now);
    });
  }

  // -----------------------------------------------------------------------
  // Login
  // -----------------------------------------------------------------------

  async beginPasskeyLogin(now = this.now()): Promise<PasskeyLoginOptions> {
    const options = await generateAuthenticationOptions({
      rpID: this.deps.config.rpId,
      userVerification: 'required',
      timeout: this.deps.config.challengeTtlSeconds * 1000,
    });
    const flowId = await this.storeChallenge(
      this.deps.sql,
      'passkey_login',
      null,
      options.challenge,
      {},
      now,
    );
    return { flow_id: flowId, options };
  }

  async completePasskeyLogin(
    input: PasskeyLoginInput,
    now = this.now(),
  ): Promise<PasskeyLoginResult> {
    // Keep the counter outside the verification transaction so failed
    // assertions are counted (a rollback would otherwise erase the attempt).
    await this.limiter.consume(
      'passkey-login',
      input.response.id,
      10,
      5 * 60,
      now,
    );
    return this.deps.sql.transaction(async (tx) => {
      const challenge = await this.loadChallenge(tx, input.flowId, 'passkey_login', now);
      const credentialId = base64urlDecode(input.response.id);
      const credentialRow = await tx.query<CredentialRow>(
        `SELECT id, account_id, credential_id, public_key, sign_count, transports
           FROM webauthn_credentials WHERE credential_id = $1`,
        [credentialId],
      );
      const row = credentialRow.rows[0];
      if (row === undefined) throw new IdentityAuthError('passkey_verification_failed');
      const account = await tx.query<{ status: string }>(
        `SELECT status FROM accounts WHERE id = $1`,
        [row.account_id],
      );
      if (account.rows[0]?.status !== 'active') {
        throw new IdentityAuthError('passkey_verification_failed');
      }
      let verified;
      try {
        verified = await verifyAuthenticationResponse({
          response: input.response,
          expectedChallenge: challenge.challenge,
          expectedOrigin: this.expectedOrigins(),
          expectedRPID: this.deps.config.rpId,
          credential: {
            id: base64urlEncode(row.credential_id),
            publicKey: Buffer.from(row.public_key),
            counter: Number(row.sign_count),
            transports: row.transports ?? [],
          },
          requireUserVerification: true,
        });
      } catch {
        throw new IdentityAuthError('passkey_verification_failed');
      }
      if (!verified.verified) throw new IdentityAuthError('passkey_verification_failed');

      await tx.query(
        `UPDATE webauthn_credentials
            SET sign_count = $1, last_used_at = $2
          WHERE id = $3`,
        [verified.authenticationInfo.newCounter, now, row.id],
      );
      await tx.query(
        `UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );
      const used = await tx.query<{ signal_device_id: number }>(
        `SELECT signal_device_id FROM devices WHERE account_id = $1`,
        [row.account_id],
      );
      const usedIds = new Set(used.rows.map((row) => row.signal_device_id));
      let suggested: number | undefined;
      for (let id = 1; id <= 127; id += 1) {
        if (!usedIds.has(id)) {
          suggested = id;
          break;
        }
      }
      if (suggested === undefined) {
        throw new IdentityConflictError('device_limit_reached');
      }
      const ticket = await this.createTicket(tx, row.account_id, 'login', now);
      return { ticket, suggested_signal_device_id: suggested };
    });
  }

  async verifyLoginTotp(input: LoginTotpInput, now = this.now()): Promise<SessionTokens> {
    // Count failed TOTP attempts before the transaction; otherwise a thrown
    // error would roll the counter back. The identifier is an HMAC of the
    // single-use login ticket.
    await this.limiter.consume(
      'login-totp',
      `ticket:${sha256(input.ticket).toString('base64url')}`,
      5,
      5 * 60,
      now,
    );
    await this.verifyAttestation(
      input.device.attestationToken,
      input.device.platform,
      input.ticket,
      now,
    );
    return this.deps.sql.transaction(async (tx) => {
      const { accountId } = await this.loadTicket(tx, input.ticket, 'login', now);
      const account = await tx.query<AccountRow>(
        `SELECT id, phone_enc, phone_key_id, phone_hmac, status
           FROM accounts WHERE id = $1`,
        [accountId],
      );
      if (account.rows[0]?.status !== 'active') {
        throw new IdentityAuthError('account_not_active');
      }
      const totpRow = await tx.query<TotpRow>(
        `SELECT account_id, secret_enc, secret_key_id, confirmed_at, last_used_step
           FROM totp_secrets WHERE account_id = $1`,
        [accountId],
      );
      const totp = totpRow.rows[0];
      if (totp === undefined || totp.confirmed_at === null) {
        throw new IdentityAuthError('totp_not_configured');
      }
      const secret = (
        await this.deps.keys.decryptField(
          { ciphertext: Buffer.from(totp.secret_enc), keyId: totp.secret_key_id },
          `totp:${accountId}`,
        )
      ).toString('utf8');
      const lastUsed =
        totp.last_used_step === null ? null : Number(totp.last_used_step);
      const result = verifyTotp(input.code, secret, now, lastUsed);
      if (!result.valid || result.matchedStep === undefined) {
        throw new IdentityAuthError('invalid_totp');
      }

      const registered = await this.registerDevice(
        tx,
        accountId,
        input.device,
        'pending',
        now,
      );
      const totpUpdate = await tx.query<{ account_id: string }>(
        `UPDATE totp_secrets
            SET last_used_step = $1
          WHERE account_id = $2
            AND (last_used_step IS NULL OR last_used_step < $1)
          RETURNING account_id`,
        [result.matchedStep, accountId],
      );
      if (totpUpdate.rows.length === 0) throw new IdentityAuthError('invalid_totp');
      await tx.query(
        `UPDATE flow_tickets SET consumed_at = $1
          WHERE token_hash = $2 AND consumed_at IS NULL`,
        [now, sha256(input.ticket)],
      );
      return this.issueTokens(tx, accountId, registered, now);
    });
  }

  // -----------------------------------------------------------------------
  // Step-up and device approval
  // -----------------------------------------------------------------------

  async beginStepUp(
    auth: AuthContext,
    action: string,
    now = this.now(),
  ): Promise<PasskeyRegistrationOptions> {
    assertStepUpAction(action);
    const device = await this.requireActiveDevice(this.deps.sql, auth, now);
    void device;
    await this.limiter.consume('step-up-begin', auth.accountId, 20, 5 * 60, now);
    const credentials = await this.credentialsFor(this.deps.sql, auth.accountId);
    const options = await generateAuthenticationOptions({
      rpID: this.deps.config.rpId,
      allowCredentials: credentials.map((credential) => ({
        id: credential.id,
        transports: credential.transports,
      })),
      userVerification: 'required',
      timeout: this.deps.config.challengeTtlSeconds * 1000,
    });
    const flowId = await this.storeChallenge(
      this.deps.sql,
      'step_up',
      auth.accountId,
      options.challenge,
      { action },
      now,
    );
    return { flow_id: flowId, options };
  }

  async verifyStepUp(
    auth: AuthContext,
    flowId: string,
    response: AuthenticationResponseJSON,
    totpCode: string,
    now = this.now(),
  ): Promise<StepUpResult> {
    await this.limiter.consume('step-up-verify', auth.accountId, 5, 5 * 60, now);
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const challenge = await this.loadChallenge(tx, flowId, 'step_up', now);
      if (challenge.account_id !== auth.accountId) {
        throw new IdentityAuthError('invalid_challenge');
      }
      const action =
        typeof challenge.data.action === 'string' ? challenge.data.action : '';
      assertStepUpAction(action);

      const credentialRow = await tx.query<CredentialRow>(
        `SELECT id, account_id, credential_id, public_key, sign_count, transports
           FROM webauthn_credentials
          WHERE account_id = $1 AND credential_id = $2`,
        [auth.accountId, base64urlDecode(response.id)],
      );
      const row = credentialRow.rows[0];
      if (row === undefined) throw new IdentityAuthError('passkey_verification_failed');

      let verified;
      try {
        verified = await verifyAuthenticationResponse({
          response,
          expectedChallenge: challenge.challenge,
          expectedOrigin: this.expectedOrigins(),
          expectedRPID: this.deps.config.rpId,
          credential: {
            id: base64urlEncode(row.credential_id),
            publicKey: Buffer.from(row.public_key),
            counter: Number(row.sign_count),
            transports: row.transports ?? [],
          },
          requireUserVerification: true,
        });
      } catch {
        throw new IdentityAuthError('passkey_verification_failed');
      }
      if (!verified.verified) throw new IdentityAuthError('passkey_verification_failed');

      const totpRow = await tx.query<TotpRow>(
        `SELECT account_id, secret_enc, secret_key_id, confirmed_at, last_used_step
           FROM totp_secrets WHERE account_id = $1`,
        [auth.accountId],
      );
      const totp = totpRow.rows[0];
      if (totp === undefined || totp.confirmed_at === null) {
        throw new IdentityAuthError('totp_not_configured');
      }
      const secret = (
        await this.deps.keys.decryptField(
          { ciphertext: Buffer.from(totp.secret_enc), keyId: totp.secret_key_id },
          `totp:${auth.accountId}`,
        )
      ).toString('utf8');
      const lastUsed =
        totp.last_used_step === null ? null : Number(totp.last_used_step);
      const result = verifyTotp(totpCode, secret, now, lastUsed);
      if (!result.valid || result.matchedStep === undefined) {
        throw new IdentityAuthError('invalid_totp');
      }

      const jti = randomUUID();
      const expiresAt = new Date(now.getTime() + this.deps.config.stepUpTtlSeconds * 1000);
      const stepUpToken = await this.deps.keys.signJwt({
        protectedHeader: { typ: 'step+jwt' },
        payload: {
          iss: this.deps.config.issuer,
          aud: `${this.deps.config.audience}:step-up`,
          sub: auth.accountId,
          device_id: auth.deviceId,
          action,
          jti,
          iat: Math.floor(now.getTime() / 1000),
          exp: Math.floor(expiresAt.getTime() / 1000),
        },
      });

      await tx.query(
        `UPDATE webauthn_credentials SET sign_count = $1, last_used_at = $2 WHERE id = $3`,
        [verified.authenticationInfo.newCounter, now, row.id],
      );
      const totpUpdate = await tx.query<{ account_id: string }>(
        `UPDATE totp_secrets
            SET last_used_step = $1
          WHERE account_id = $2
            AND (last_used_step IS NULL OR last_used_step < $1)
          RETURNING account_id`,
        [result.matchedStep, auth.accountId],
      );
      if (totpUpdate.rows.length === 0) throw new IdentityAuthError('invalid_totp');
      await tx.query(
        `UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2`,
        [now, challenge.id],
      );
      await tx.query(
        `INSERT INTO step_up_grants
           (jti, account_id, device_id, action, expires_at, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [jti, auth.accountId, auth.deviceId, action, expiresAt, now],
      );
      return { step_up_token: stepUpToken, expires_at: expiresAt.toISOString() };
    });
  }

  async approveDevice(input: DeviceApprovalInput, now = this.now()): Promise<void> {
    await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, input.auth, now);
      const claims = await this.verifyStepUpToken(tx, input.stepUpToken, 'device.approve', now);
      if (
        claims.sub !== input.auth.accountId ||
        claims.device_id !== input.auth.deviceId
      ) {
        throw new IdentityAuthError('step_up_binding_mismatch');
      }

      const target = await tx.query<DeviceRow>(
        `SELECT id, account_id, routing_id, signal_device_id, registration_id,
                dpop_thumbprint, platform, device_name_enc, device_name_key_id,
                status, trusted_at, last_seen_at, created_at
           FROM devices WHERE id = $1 AND account_id = $2`,
        [input.targetDeviceId, input.auth.accountId],
      );
      if (target.rows[0]?.status !== 'pending') {
        throw new IdentityNotFoundError('pending_device_not_found');
      }
      await tx.query(
        `UPDATE devices
            SET status = 'active', trusted_at = $1
          WHERE id = $2 AND account_id = $3 AND status = 'pending'`,
        [now, input.targetDeviceId, input.auth.accountId],
      );
      await tx.query(
        `UPDATE step_up_grants SET used_at = $1 WHERE jti = $2`,
        [now, claims.jti],
      );
    });
  }

  /**
   * Auth endpoints may be called by a pending (not yet approved) device so it
   * can poll its approval state. Revoked/deleted devices are always rejected.
   */
  async isDeviceUsable(deviceId: string): Promise<boolean> {
    const result = await this.deps.sql.query<{ usable: boolean }>(
      `SELECT true AS usable
         FROM devices d
         JOIN accounts a ON a.id = d.account_id
        WHERE d.id = $1
          AND d.status <> 'revoked'
          AND a.status = 'active'`,
      [deviceId],
    );
    return result.rows.length > 0;
  }

  /** Internal relay introspection: revoked/deleted devices are not active. */
  async isDeviceActive(deviceId: string): Promise<boolean> {
    const result = await this.deps.sql.query<{ active: boolean }>(
      `SELECT true AS active
         FROM devices d
         JOIN accounts a ON a.id = d.account_id
        WHERE d.id = $1
          AND d.status = 'active'
          AND a.status = 'active'`,
      [deviceId],
    );
    return result.rows.length > 0;
  }

  async listDevices(auth: AuthContext): Promise<DeviceView[]> {
    const result = await this.deps.sql.query<DeviceRow>(
      `SELECT id, account_id, routing_id, signal_device_id, registration_id,
              dpop_thumbprint, platform, device_name_enc, device_name_key_id,
              status, trusted_at, last_seen_at, created_at
         FROM devices WHERE account_id = $1 ORDER BY created_at ASC`,
      [auth.accountId],
    );
    const views: DeviceView[] = [];
    for (const row of result.rows) {
      let name: string | null = null;
      if (row.device_name_enc !== null && row.device_name_key_id !== null) {
        try {
          name = (
            await this.deps.keys.decryptField(
              {
                ciphertext: Buffer.from(row.device_name_enc),
                keyId: row.device_name_key_id,
              },
              `device-name:${auth.accountId}:${row.id}`,
            )
          ).toString('utf8');
        } catch {
          name = null;
        }
      }
      views.push({
        id: row.id,
        routing_id: base64urlEncode(row.routing_id),
        signal_device_id: row.signal_device_id,
        platform: row.platform,
        status: row.status,
        device_name: name,
        created_at: new Date(row.created_at).toISOString(),
        trusted_at: row.trusted_at === null ? null : new Date(row.trusted_at).toISOString(),
        last_seen_at:
          row.last_seen_at === null ? null : new Date(row.last_seen_at).toISOString(),
        current: row.id === auth.deviceId,
      });
    }
    return views;
  }

  async renameDevice(
    auth: AuthContext,
    targetDeviceId: string,
    name: string,
    now = this.now(),
  ): Promise<void> {
    const trimmed = name.trim();
    if (trimmed.length === 0 || trimmed.length > 64) {
      throw new IdentityInputError('invalid_device_name');
    }
    const encrypted = await this.deps.keys.encryptField(
      Buffer.from(trimmed, 'utf8'),
      `device-name:${auth.accountId}:${targetDeviceId}`,
    );
    await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const target = await tx.query<{ id: string }>(
        `SELECT id FROM devices WHERE id = $1 AND account_id = $2`,
        [targetDeviceId, auth.accountId],
      );
      if (target.rows[0] === undefined) {
        throw new IdentityNotFoundError('device_not_found');
      }
      await tx.query(
        `UPDATE devices
            SET device_name_enc = $1, device_name_key_id = $2
          WHERE id = $3 AND account_id = $4`,
        [encrypted.ciphertext, encrypted.keyId, targetDeviceId, auth.accountId],
      );
      await this.audit(
        tx,
        'device.rename',
        auth.accountId,
        auth.deviceId,
        'success',
        { target_device_id: targetDeviceId },
      );
    });
  }

  async logout(auth: AuthContext, now = this.now()): Promise<void> {
    await this.deps.sql.transaction(async (tx) => {
      const device = await this.requireDevice(tx, auth, now);
      await tx.query(
        `UPDATE refresh_sessions
            SET revoked_at = $1
          WHERE account_id = $2 AND device_id = $3 AND revoked_at IS NULL`,
        [now, auth.accountId, device.id],
      );
      await tx.query(
        `DELETE FROM push_tokens
          WHERE account_id = $1 AND device_id = $2`,
        [auth.accountId, device.id],
      );
      await this.audit(tx, 'auth.logout', auth.accountId, device.id, 'success', {});
    });
  }

  async registerPushToken(
    auth: AuthContext,
    provider: 'fcm' | 'apns',
    token: string,
    now = this.now(),
  ): Promise<{ id: string; provider: 'fcm' | 'apns' }> {
    if (provider !== 'fcm' && provider !== 'apns') {
      throw new IdentityInputError('invalid_push_provider');
    }
    if (!/^[A-Za-z0-9._:-]{1,4096}$/u.test(token)) {
      throw new IdentityInputError('invalid_push_token');
    }
    return this.deps.sql.transaction(async (tx) => {
      const device = await this.requireActiveDevice(tx, auth, now);
      const expected = device.platform === 'android' ? 'fcm' : 'apns';
      if (provider !== expected) throw new IdentityInputError('push_provider_mismatch');
      const encrypted = await this.deps.keys.encryptField(
        Buffer.from(token, 'utf8'),
        `push-token:${auth.accountId}:${device.id}`,
      );
      const result = await tx.query<{ id: string }>(
        `INSERT INTO push_tokens
           (id, account_id, device_id, provider, token_enc, token_key_id, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
         ON CONFLICT (device_id) DO UPDATE
           SET provider = EXCLUDED.provider,
               token_enc = EXCLUDED.token_enc,
               token_key_id = EXCLUDED.token_key_id,
               updated_at = EXCLUDED.updated_at
         RETURNING id`,
        [
          randomUUID(),
          auth.accountId,
          device.id,
          provider,
          encrypted.ciphertext,
          encrypted.keyId,
          now,
        ],
      );
      return { id: result.rows[0]?.id ?? '', provider };
    });
  }

  async deletePushToken(auth: AuthContext, now = this.now()): Promise<void> {
    await this.deps.sql.transaction(async (tx) => {
      const device = await this.requireDevice(tx, auth, now);
      await tx.query(
        `DELETE FROM push_tokens WHERE account_id = $1 AND device_id = $2`,
        [auth.accountId, device.id],
      );
    });
  }

  async revokeDevice(
    auth: AuthContext,
    targetDeviceId: string,
    stepUpToken: string,
    now = this.now(),
  ): Promise<void> {
    const drainId = await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(
        tx,
        stepUpToken,
        'device.revoke',
        now,
      );
      requireStepUpBinding(claims, auth);
      const target = await tx.query<DeviceRow>(
        `SELECT id, account_id, routing_id, signal_device_id, registration_id,
                dpop_thumbprint, platform, device_name_enc, device_name_key_id,
                status, trusted_at, last_seen_at, created_at
           FROM devices WHERE id = $1 AND account_id = $2`,
        [targetDeviceId, auth.accountId],
      );
      if (target.rows[0] === undefined) throw new IdentityNotFoundError('device_not_found');
      let relayDrainId: string | null = null;
      if (target.rows[0].status !== 'revoked') {
        await tx.query(
          `UPDATE devices SET status = 'revoked', revoked_at = $1
            WHERE id = $2 AND account_id = $3`,
          [now, targetDeviceId, auth.accountId],
        );
        await tx.query(
          `UPDATE refresh_sessions SET revoked_at = $1
            WHERE account_id = $2 AND device_id = $3 AND revoked_at IS NULL`,
          [now, auth.accountId, targetDeviceId],
        );
        await tx.query(`DELETE FROM device_prekeys WHERE device_id = $1`, [targetDeviceId]);
        await tx.query(
          `DELETE FROM push_tokens WHERE account_id = $1 AND device_id = $2`,
          [auth.accountId, targetDeviceId],
        );
        relayDrainId = await this.enqueueRelayDrain(
          tx,
          [Buffer.from(target.rows[0].routing_id)],
          'device.revoke',
          now,
        );
      }
      await this.audit(
        tx,
        'device.revoke',
        auth.accountId,
        auth.deviceId,
        'success',
        { target_device_id: targetDeviceId },
      );
      return relayDrainId;
    });
    if (drainId !== null) await this.processDrainById(drainId, now);
  }

  async revokeAllDevices(
    auth: AuthContext,
    stepUpToken: string,
    keepCurrent: boolean,
    now = this.now(),
  ): Promise<{ revoked: number }> {
    const result = await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(
        tx,
        stepUpToken,
        'device.revoke_all',
        now,
      );
      requireStepUpBinding(claims, auth);
      const devices = await tx.query<{ id: string; routing_id: Uint8Array }>(
        `SELECT id, routing_id FROM devices
          WHERE account_id = $1 AND status <> 'revoked'
            AND ($2::boolean = false OR id <> $3)`,
        [auth.accountId, keepCurrent, auth.deviceId],
      );
      const ids = devices.rows.map((row) => row.id);
      const routingIds = devices.rows.map((row) => Buffer.from(row.routing_id));
      for (const id of ids) {
        await tx.query(
          `UPDATE devices SET status = 'revoked', revoked_at = $1
            WHERE id = $2 AND account_id = $3`,
          [now, id, auth.accountId],
        );
        await tx.query(
          `UPDATE refresh_sessions SET revoked_at = $1
            WHERE account_id = $2 AND device_id = $3 AND revoked_at IS NULL`,
          [now, auth.accountId, id],
        );
        await tx.query(`DELETE FROM device_prekeys WHERE device_id = $1`, [id]);
        await tx.query(
          `DELETE FROM push_tokens WHERE account_id = $1 AND device_id = $2`,
          [auth.accountId, id],
        );
      }
      const drainId = await this.enqueueRelayDrain(
        tx,
        routingIds,
        'device.revoke_all',
        now,
      );
      await this.audit(
        tx,
        'device.revoke_all',
        auth.accountId,
        auth.deviceId,
        'success',
        { revoked_count: ids.length, keep_current: keepCurrent },
      );
      return { revoked: ids.length, drainId };
    });
    if (result.drainId !== null) await this.processDrainById(result.drainId, now);
    return { revoked: result.revoked };
  }

  async deleteAccount(
    auth: AuthContext,
    stepUpToken: string,
    now = this.now(),
  ): Promise<void> {
    const drainId = await this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const claims = await this.verifyStepUpToken(
        tx,
        stepUpToken,
        'account.delete',
        now,
      );
      requireStepUpBinding(claims, auth);
      const account = await tx.query<AccountRow>(
        `SELECT id, phone_enc, phone_key_id, phone_hmac, status
           FROM accounts WHERE id = $1`,
        [auth.accountId],
      );
      if (account.rows[0] === undefined) throw new IdentityNotFoundError('account_not_found');
      const devices = await tx.query<{ routing_id: Uint8Array }>(
        `SELECT routing_id FROM devices WHERE account_id = $1`,
        [auth.accountId],
      );
      const drainId = await this.enqueueRelayDrain(
        tx,
        devices.rows.map((row) => Buffer.from(row.routing_id)),
        'account.delete',
        now,
      );

      // The account row cascades devices, prekeys, credentials, TOTP secrets,
      // recovery codes, refresh sessions, challenges, tickets and step-up
      // grants. SMS challenges are keyed only by phone HMAC and need explicit
      // removal. No message/history table exists anywhere in this DB. The
      // relay_drains outbox row deliberately survives until the relay drains
      // envelopes addressed to the deleted devices.
      await tx.query(
        `DELETE FROM sms_challenges WHERE phone_hmac = $1`,
        [account.rows[0].phone_hmac],
      );
      await this.audit(
        tx,
        'account.delete',
        auth.accountId,
        auth.deviceId,
        'success',
        { requested_by: 'user', relay_drain_queued: drainId !== null },
      );
      await tx.query(`DELETE FROM accounts WHERE id = $1`, [auth.accountId]);
      return drainId;
    });
    if (drainId !== null) await this.processDrainById(drainId, now);
  }

  async uploadPreKeys(
    auth: AuthContext,
    targetDeviceId: string,
    input: PreKeyUploadInput,
    now = this.now(),
  ): Promise<{ accepted: number }> {
    if ((input.signed_prekeys?.length ?? 0) + (input.kyber_prekeys?.length ?? 0) +
        (input.one_time_prekeys?.length ?? 0) > MAX_OTK) {
      throw new IdentityInputError('too_many_prekeys');
    }
    await this.limiter.consume('prekey-upload', auth.deviceId, 20, 5 * 60, now);
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      if (targetDeviceId !== auth.deviceId) {
        throw new IdentityAuthError('device_binding_mismatch');
      }
      let accepted = 0;
      for (const [kind, keys] of [
        ['signed', input.signed_prekeys ?? []],
        ['kyber', input.kyber_prekeys ?? []],
        ['otk', input.one_time_prekeys ?? []],
      ] as const) {
        for (const key of keys) {
          validatePreKey(key, kind === 'otk' ? 'otk' : kind);
          const publicKey = base64urlDecode(key.publicKey, 4096);
          const signature = key.signature === undefined
            ? null
            : base64urlDecode(key.signature, 4096);
          const result = await tx.query<{ key_id: number }>(
            `INSERT INTO device_prekeys
               (device_id, kind, key_id, public_key, signature, uploaded_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (device_id, kind, key_id) DO NOTHING
             RETURNING key_id`,
            [auth.deviceId, kind, key.id, publicKey, signature, now],
          );
          accepted += result.rows.length;
        }
      }
      return { accepted };
    });
  }

  async isActiveDeviceRoutingId(routingId: Buffer): Promise<boolean> {
    const rows = await this.deps.sql.query<{ id: string }>(
      `SELECT id FROM devices
        WHERE routing_id = $1 AND status = 'active'`,
      [routingId],
    );
    return rows.rows.length > 0;
  }

  /**
   * Public device card for manual pairing/header authentication. It returns
   * the account/device binding and identity public key but no prekeys and
   * never consumes a one-time prekey. The caller must already be an active
   * device; the target must be active.
   */
  async getDeviceIdentity(
    auth: AuthContext,
    targetDeviceId: string,
    now = this.now(),
  ): Promise<DeviceIdentityView> {
    await this.limiter.consume('device-identity', auth.deviceId, 120, 5 * 60, now);
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      const result = await tx.query<{
        id: string;
        account_id: string;
        routing_id: Uint8Array;
        signal_device_id: number;
        identity_key_pub: Uint8Array;
        status: string;
      }>(
        `SELECT id, account_id, routing_id, signal_device_id, identity_key_pub, status
           FROM devices WHERE id = $1`,
        [targetDeviceId],
      );
      const device = result.rows[0];
      if (device === undefined || device.status !== 'active') {
        throw new IdentityNotFoundError('device_identity_not_found');
      }
      return {
        account_id: device.account_id,
        device_uuid: device.id,
        routing_id: base64urlEncode(device.routing_id),
        signal_device_id: device.signal_device_id,
        identity_key: base64urlEncode(device.identity_key_pub),
      };
    });
  }

  async getPreKeyBundle(
    auth: AuthContext,
    targetDeviceId: string,
    now = this.now(),
  ): Promise<PreKeyBundleView> {
    await this.limiter.consume('prekey-bundle', auth.deviceId, 60, 5 * 60, now);
    return this.deps.sql.transaction(async (tx) => {
      await this.requireActiveDevice(tx, auth, now);
      return this.preKeyBundleForDevice(tx, targetDeviceId, now);
    });
  }

  private async preKeyBundleForDevice(
    tx: Sql,
    targetDeviceId: string,
    now: Date,
  ): Promise<PreKeyBundleView> {
    const device = await tx.query<{
      id: string;
      signal_device_id: number;
      registration_id: number;
      identity_key_pub: Uint8Array;
      status: string;
    }>(
      `SELECT id, signal_device_id, registration_id, identity_key_pub, status
         FROM devices WHERE id = $1`,
      [targetDeviceId],
    );
    const target = device.rows[0];
    if (target === undefined || target.status !== 'active') {
      throw new IdentityNotFoundError('prekey_bundle_not_found');
    }
    const signed = await tx.query<{
      key_id: number;
      public_key: Uint8Array;
      signature: Uint8Array | null;
    }>(
      `SELECT key_id, public_key, signature
         FROM device_prekeys
        WHERE device_id = $1 AND kind = 'signed'
        ORDER BY uploaded_at DESC, key_id DESC
        LIMIT 1`,
      [targetDeviceId],
    );
    const kyber = await tx.query<{
      key_id: number;
      public_key: Uint8Array;
      signature: Uint8Array | null;
    }>(
      `SELECT key_id, public_key, signature
         FROM device_prekeys
        WHERE device_id = $1 AND kind = 'kyber'
        ORDER BY uploaded_at DESC, key_id DESC
        LIMIT 1`,
      [targetDeviceId],
    );
    if (
      signed.rows[0] === undefined ||
      kyber.rows[0] === undefined ||
      signed.rows[0].signature === null ||
      kyber.rows[0].signature === null
    ) {
      throw new IdentityNotFoundError('prekey_bundle_not_found');
    }
    // Consume a single one-time prekey atomically. libsignal permits a
    // bundle without OTK, so depletion returns null rather than reusing one.
    const otk = await tx.query<{ key_id: number; public_key: Uint8Array }>(
      `WITH candidate AS (
         SELECT key_id FROM device_prekeys
          WHERE device_id = $1 AND kind = 'otk' AND consumed_at IS NULL
          ORDER BY uploaded_at ASC, key_id ASC
          LIMIT 1
          FOR UPDATE SKIP LOCKED
       )
       UPDATE device_prekeys dp
          SET consumed_at = $2
         FROM candidate
        WHERE dp.device_id = $1
          AND dp.kind = 'otk'
          AND dp.key_id = candidate.key_id
       RETURNING dp.key_id, dp.public_key`,
      [targetDeviceId, now],
    );
    const oneTime = otk.rows[0];
    return {
      device_id: target.signal_device_id,
      registration_id: target.registration_id,
      identity_key: base64urlEncode(target.identity_key_pub),
      signed_prekey: {
        id: signed.rows[0].key_id,
        public_key: base64urlEncode(signed.rows[0].public_key),
        signature: base64urlEncode(signed.rows[0].signature),
      },
      kyber_prekey: {
        id: kyber.rows[0].key_id,
        public_key: base64urlEncode(kyber.rows[0].public_key),
        signature: base64urlEncode(kyber.rows[0].signature),
      },
      one_time_prekey:
        oneTime === undefined
          ? null
          : {
              id: oneTime.key_id,
              public_key: base64urlEncode(oneTime.public_key),
            },
    };
  }

  async consumeFederationRate(
    auth: AuthContext,
    scope: string,
    limit: number,
    windowSeconds: number,
    now = this.now(),
  ): Promise<void> {
    await this.limiter.consume(scope, auth.deviceId, limit, windowSeconds, now);
  }

  async getOwnAddress(auth: AuthContext): Promise<{
    address: string;
    localpart: string;
    domain: string;
  }> {
    const rows = await this.deps.sql.query<{ localpart: string | null }>(
      'SELECT localpart FROM accounts WHERE id = $1',
      [auth.accountId],
    );
    const localpart = rows.rows[0]?.localpart;
    if (localpart === null || localpart === undefined) {
      throw new IdentityNotFoundError('address_not_set');
    }
    const domain = this.deps.config.rpId;
    return {
      address: `${localpart}@${domain}`,
      localpart,
      domain,
    };
  }

  async getFederatedDeviceIdentity(
    localpartInput: string,
    deviceUuid: string,
  ): Promise<DeviceIdentityView> {
    const localpart = localpartInput.trim().toLowerCase();
    if (
      !/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/u.test(localpart) ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
        deviceUuid,
      )
    ) {
      throw new IdentityNotFoundError('device_identity_not_found');
    }
    const rows = await this.deps.sql.query<{
      id: string;
      account_id: string;
      routing_id: Uint8Array;
      signal_device_id: number;
      identity_key_pub: Uint8Array;
    }>(
      `SELECT d.id, d.account_id, d.routing_id, d.signal_device_id, d.identity_key_pub
         FROM devices d
         JOIN accounts a ON a.id = d.account_id
        WHERE lower(a.localpart) = $1
          AND a.status = 'active'
          AND d.id = $2
          AND d.status = 'active'`,
      [localpart, deviceUuid],
    );
    const device = rows.rows[0];
    if (device === undefined) {
      throw new IdentityNotFoundError('device_identity_not_found');
    }
    return {
      account_id: device.account_id,
      device_uuid: device.id,
      routing_id: base64urlEncode(device.routing_id),
      signal_device_id: device.signal_device_id,
      identity_key: base64urlEncode(device.identity_key_pub),
    };
  }

  /**
   * Resolve an organization-local address for an allowlisted federation peer.
   * Only the address, account id and account status are exposed; phone/name
   * and key material are deliberately not part of this response.
   */
  async resolveAddress(
    localpartInput: string,
  ): Promise<{
    address: string;
    domain: string;
    localpart: string;
    account_id: string;
    status: string;
  }> {
    const localpart = localpartInput.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/u.test(localpart)) {
      throw new IdentityNotFoundError('address_not_found');
    }
    const rows = await this.deps.sql.query<{
      id: string;
      localpart: string;
      status: string;
    }>(
      `SELECT id, localpart, status FROM accounts
        WHERE lower(localpart) = $1`,
      [localpart],
    );
    const account = rows.rows[0];
    if (account === undefined) {
      throw new IdentityNotFoundError('address_not_found');
    }
    const domain = this.deps.config.rpId;
    return {
      address: `${account.localpart}@${domain}`,
      domain,
      localpart: account.localpart,
      account_id: account.id,
      status: account.status,
    };
  }

  /**
   * Federation-only prekey lookup by address. Returns active device bundles
   * plus the opaque routing id needed to build a remote libsignal address.
   * One-time prekeys are consumed exactly as for a local device lookup.
   */
  async resolvePreKeyBundles(
    localpartInput: string,
    now = this.now(),
  ): Promise<{
    address: string;
    domain: string;
    localpart: string;
    account_id: string;
    devices: Array<{
      device_uuid: string;
      routing_id: string;
      bundle: PreKeyBundleView;
    }>;
  }> {
    const localpart = localpartInput.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/u.test(localpart)) {
      throw new IdentityNotFoundError('prekey_bundle_not_found');
    }
    return this.deps.sql.transaction(async (tx) => {
      const accountRows = await tx.query<{ id: string; localpart: string }>(
        `SELECT id, localpart FROM accounts
          WHERE lower(localpart) = $1 AND status = 'active'`,
        [localpart],
      );
      const account = accountRows.rows[0];
      if (account === undefined) {
        throw new IdentityNotFoundError('prekey_bundle_not_found');
      }
      const devices = await tx.query<{
        id: string;
        routing_id: Uint8Array;
      }>(
        `SELECT id, routing_id FROM devices
          WHERE account_id = $1 AND status = 'active'
          ORDER BY signal_device_id ASC`,
        [account.id],
      );
      if (devices.rows.length === 0) {
        throw new IdentityNotFoundError('prekey_bundle_not_found');
      }
      const bundles: Array<{
        device_uuid: string;
        routing_id: string;
        bundle: PreKeyBundleView;
      }> = [];
      for (const device of devices.rows) {
        bundles.push({
          device_uuid: device.id,
          routing_id: base64urlEncode(device.routing_id),
          bundle: await this.preKeyBundleForDevice(tx, device.id, now),
        });
      }
      const domain = this.deps.config.rpId;
      return {
        address: `${account.localpart}@${domain}`,
        domain,
        localpart: account.localpart,
        account_id: account.id,
        devices: bundles,
      };
    });
  }

  /**
   * Manual contact pairing: resolve a device by its opaque routing id and
   * return the same prekey bundle plus the account/device identifiers needed
   * to build a libsignal address. No phone/name/contact list is involved.
   */
  async resolvePreKeyBundle(
    auth: AuthContext,
    recipientRoutingId: Buffer,
    now = this.now(),
  ): Promise<ResolvedPreKeyBundle> {
    await this.limiter.consume('prekey-resolve', auth.deviceId, 30, 5 * 60, now);
    const target = await this.deps.sql.query<{
      id: string;
      account_id: string;
      routing_id: Uint8Array;
    }>(
      `SELECT id, account_id, routing_id FROM devices
        WHERE routing_id = $1 AND status = 'active'`,
      [recipientRoutingId],
    );
    const device = target.rows[0];
    if (device === undefined) {
      throw new IdentityNotFoundError('prekey_bundle_not_found');
    }
    const bundle = await this.getPreKeyBundle(auth, device.id, now);
    const siblings = await this.deps.sql.query<{
      id: string;
      routing_id: Uint8Array;
      signal_device_id: number;
    }>(
      `SELECT id, routing_id, signal_device_id
         FROM devices
        WHERE account_id = $1 AND status = 'active'
        ORDER BY signal_device_id ASC`,
      [device.account_id],
    );
    return {
      ...bundle,
      account_id: device.account_id,
      device_uuid: device.id,
      routing_id: base64urlEncode(device.routing_id),
      devices: siblings.rows.map((row) => ({
        device_uuid: row.id,
        routing_id: base64urlEncode(row.routing_id),
        signal_device_id: row.signal_device_id,
      })),
    };
  }

  // -----------------------------------------------------------------------
  // Token refresh
  // -----------------------------------------------------------------------

  async refresh(
    refreshToken: string,
    dpopProof: string,
    path: string,
    now = this.now(),
  ): Promise<SessionTokens> {
    const tokenHash = sha256(refreshToken);
    const sessionResult = await this.deps.sql.query<RefreshRow>(
      `SELECT id, account_id, device_id, family_id, token_hash, dpop_thumbprint,
              expires_at, used_at, revoked_at
         FROM refresh_sessions WHERE token_hash = $1`,
      [tokenHash],
    );
    const session = sessionResult.rows[0];
    if (session === undefined || session.revoked_at !== null) {
      throw new IdentityAuthError('invalid_refresh_token');
    }
    if (new Date(session.expires_at).getTime() <= now.getTime()) {
      throw new IdentityAuthError('refresh_expired');
    }
    if (session.used_at !== null) {
      await this.revokeFamily(session.family_id, now);
      throw new IdentityAuthError('refresh_reused');
    }

    const deviceResult = await this.deps.sql.query<DeviceRow>(
      `SELECT id, account_id, routing_id, signal_device_id, registration_id,
              dpop_thumbprint, platform, device_name_enc, device_name_key_id,
              status, trusted_at, last_seen_at, created_at
         FROM devices WHERE id = $1 AND account_id = $2`,
      [session.device_id, session.account_id],
    );
    const device = deviceResult.rows[0];
    if (device === undefined || device.status === 'revoked') {
      throw new IdentityAuthError('device_revoked');
    }
    await this.limiter.consume('refresh', device.id, 30, 5 * 60, now);

    try {
      await verifyDpopProof({
        proof: dpopProof,
        method: 'POST',
        path,
        publicOrigin: this.deps.config.publicOrigin,
        now,
        replayStore: this.deps.replayStore,
        expectedThumbprint: session.dpop_thumbprint,
      });
    } catch {
      throw new IdentityAuthError('invalid_dpop');
    }

    const result = await this.deps.sql.transaction(async (tx) => {
      const consumed = await tx.query<{ id: string }>(
        `UPDATE refresh_sessions
            SET used_at = $1
          WHERE id = $2 AND used_at IS NULL AND revoked_at IS NULL
          RETURNING id`,
        [now, session.id],
      );
      if (consumed.rows.length === 0) {
        return { reused: true as const };
      }

      const issued = await this.issueTokens(
        tx,
        session.account_id,
        device,
        now,
        session.family_id,
      );
      return { reused: false as const, issued };
    });

    if (result.reused) {
      // Commit this outside the failed exchange: a concurrent replay must
      // still revoke the family rather than being rolled back with the throw.
      await this.revokeFamily(session.family_id, now);
      throw new IdentityAuthError('refresh_reused');
    }
    return result.issued;
  }

  async revokeFamily(familyId: string, now = this.now(), sql: Sql = this.deps.sql): Promise<void> {
    await sql.query(
      `UPDATE refresh_sessions
          SET revoked_at = $1
        WHERE family_id = $2 AND revoked_at IS NULL`,
      [now, familyId],
    );
  }

  // -----------------------------------------------------------------------
  // Internal helpers
  // -----------------------------------------------------------------------

  private async verifyAttestation(
    token: string | undefined,
    platform: 'android' | 'ios',
    challenge: string,
    now: Date,
  ): Promise<void> {
    const verifier = this.deps.attestation;
    if (verifier === undefined) return;
    if (token === undefined || token.trim() === '') {
      throw new IdentityAttestationError('attestation_required');
    }
    try {
      await verifier.verify(token, platform, challenge, now);
    } catch {
      throw new IdentityAttestationError('attestation_failed');
    }
    // One-shot tokens must not be replayable across registration/login calls.
    // Play Integrity is not challenge-bound; App Attest is, but both are
    // single-use by policy. Only a short-lived SHA-256 hash is stored.
    await this.deps.sql.query(
      `DELETE FROM attestation_replays WHERE expires_at <= $1`,
      [now],
    );
    const inserted = await this.deps.sql.query<{ token_hash: Uint8Array }>(
      `INSERT INTO attestation_replays (token_hash, expires_at)
       VALUES ($1, $2)
       ON CONFLICT (token_hash) DO NOTHING
       RETURNING token_hash`,
      [sha256(token), new Date(now.getTime() + 10 * 60 * 1000)],
    );
    if (inserted.rows.length === 0) {
      throw new IdentityAttestationError('attestation_replayed');
    }
  }

  private async registerDevice(
    tx: Sql,
    accountId: string,
    input: DeviceRegistrationInput,
    status: 'pending' | 'active',
    now: Date,
  ): Promise<DeviceRow> {
    if (input.name.length === 0 || input.name.length > DEVICE_NAME_MAX) {
      throw new IdentityInputError('invalid_device_name');
    }
    if (input.platform !== 'android' && input.platform !== 'ios') {
      throw new IdentityInputError('invalid_platform');
    }
    if (
      !Number.isInteger(input.registrationId) ||
      input.registrationId < 1 ||
      input.registrationId > 16383
    ) {
      throw new IdentityInputError('invalid_registration_id');
    }
    const parsedDpop = DpopPublicJwkSchema.safeParse(input.dpopJwk);
    if (!parsedDpop.success || 'd' in parsedDpop.data) {
      throw new IdentityInputError('invalid_dpop_jwk');
    }
    const thumbprint = await calculateJwkThumbprint(
      parsedDpop.data as unknown as JWK,
      'sha256',
    );
    const identityKey = base64urlDecode(input.identityKey, 256);
    if (identityKey.length === 0) throw new IdentityInputError('invalid_identity_key');

    validatePreKey(input.signedPreKey, 'signed');
    validatePreKey(input.kyberPreKey, 'kyber');
    if (
      input.oneTimePreKeys !== undefined &&
      input.oneTimePreKeys.length > MAX_OTK
    ) {
      throw new IdentityInputError('too_many_one_time_prekeys');
    }

    const account = await tx.query<AccountRow>(
      `SELECT id, phone_enc, phone_key_id, phone_hmac, status
         FROM accounts WHERE id = $1 FOR UPDATE`,
      [accountId],
    );
    if (account.rows[0] === undefined) throw new IdentityNotFoundError('account_not_found');

    const existing = await tx.query<{ signal_device_id: number; status: string }>(
      `SELECT signal_device_id, status FROM devices WHERE account_id = $1`,
      [accountId],
    );
    const activeCount = existing.rows.filter((row) => row.status !== 'revoked').length;
    if (activeCount >= this.deps.config.maxDevicesPerAccount) {
      throw new IdentityConflictError('too_many_devices');
    }
    const used = new Set(existing.rows.map((row) => row.signal_device_id));
    let signalDeviceId = 1;
    while (used.has(signalDeviceId) && signalDeviceId <= 127) signalDeviceId += 1;
    if (signalDeviceId > 127) throw new IdentityConflictError('too_many_devices');

    const deviceId = randomUUID();
    const routingId = randomBytes(16);
    const encryptedName = await this.deps.keys.encryptField(
      Buffer.from(input.name, 'utf8'),
      `device-name:${accountId}:${deviceId}`,
    );
    const inserted = await tx.query<DeviceRow>(
      `INSERT INTO devices
         (id, account_id, routing_id, signal_device_id, registration_id,
          identity_key_pub, dpop_key_jwk, dpop_thumbprint, platform,
          device_name_enc, device_name_key_id, status, trusted_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13, $14)
       RETURNING id, account_id, routing_id, signal_device_id, registration_id,
                 dpop_thumbprint, platform, device_name_enc, device_name_key_id,
                 status, trusted_at, last_seen_at, created_at`,
      [
        deviceId,
        accountId,
        routingId,
        signalDeviceId,
        input.registrationId,
        identityKey,
        JSON.stringify(parsedDpop.data),
        thumbprint,
        input.platform,
        encryptedName.ciphertext,
        encryptedName.keyId,
        status,
        status === 'active' ? now : null,
        now,
      ],
    );

    for (const prekey of [
      { ...input.signedPreKey, kind: 'signed' as const },
      { ...input.kyberPreKey, kind: 'kyber' as const },
      ...(input.oneTimePreKeys ?? []).map((key) => ({ ...key, kind: 'otk' as const })),
    ]) {
      const publicKey = base64urlDecode(prekey.publicKey, 4096);
      const signature =
        prekey.signature === undefined
          ? null
          : base64urlDecode(prekey.signature, 4096);
      await tx.query(
        `INSERT INTO device_prekeys
           (device_id, kind, key_id, public_key, signature, uploaded_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [deviceId, prekey.kind, prekey.id, publicKey, signature, now],
      );
    }

    const row = inserted.rows[0];
    if (row === undefined) throw new IdentityAuthError('device_registration_failed');
    return row;
  }

  private async issueTokens(
    tx: Sql,
    accountId: string,
    device: DeviceRow,
    now: Date,
    familyId: string = randomUUID(),
  ): Promise<SessionTokens> {
    const accessExpires = new Date(
      now.getTime() + this.deps.config.accessTokenTtlSeconds * 1000,
    );
    const scope = device.status === 'active' ? 'session' : 'device:pending';
    const accessToken = await this.deps.keys.signJwt({
      protectedHeader: { typ: 'at+jwt' },
      payload: {
        iss: this.deps.config.issuer,
        aud: this.deps.config.audience,
        sub: accountId,
        device_id: device.id,
        routing_id: base64urlEncode(device.routing_id),
        scope,
        cnf: { jkt: device.dpop_thumbprint },
        iat: Math.floor(now.getTime() / 1000),
        exp: Math.floor(accessExpires.getTime() / 1000),
        jti: randomUUID(),
      },
    });

    const refreshToken = randomToken(32);
    const refreshExpires = new Date(
      now.getTime() + this.deps.config.refreshTokenTtlSeconds * 1000,
    );
    await tx.query(
      `INSERT INTO refresh_sessions
         (id, account_id, device_id, family_id, token_hash, dpop_thumbprint,
          created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        randomUUID(),
        accountId,
        device.id,
        familyId,
        sha256(refreshToken),
        device.dpop_thumbprint,
        now,
        refreshExpires,
      ],
    );
    await tx.query(
      `UPDATE devices SET last_seen_at = $1 WHERE id = $2`,
      [now, device.id],
    );

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      expires_in: this.deps.config.accessTokenTtlSeconds,
      token_type: 'DPoP',
      device_status: device.status === 'active' ? 'active' : 'pending',
    };
  }

  private async audit(
    tx: Sql,
    eventType: string,
    accountId: string,
    actorDeviceId: string | null,
    outcome: string,
    metadata: Record<string, unknown>,
  ): Promise<void> {
    await tx.query(
      `INSERT INTO audit_events
         (event_type, account_id, actor_device_id, outcome, metadata)
       VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [eventType, accountId, actorDeviceId, outcome, JSON.stringify(metadata)],
    );
  }

  private async enqueueRelayDrain(
    tx: Sql,
    routingIds: readonly Buffer[],
    reason: RelayDrainReason,
    now: Date,
  ): Promise<string | null> {
    if (routingIds.length === 0) return null;
    const id = randomUUID();
    await tx.query(
      `INSERT INTO relay_drains
         (id, routing_ids, reason, next_attempt_at, created_at)
       VALUES ($1, $2::jsonb, $3, $4, $4)`,
      [
        id,
        JSON.stringify(routingIds.map((value) => value.toString('base64url'))),
        reason,
        now,
      ],
    );
    return id;
  }

  /**
   * Best-effort immediate processing; failures remain in the outbox and are
   * retried by the auth worker. A duplicate drain is safe because the relay
   * delete is idempotent.
   */
  async processPendingDrains(limit = 100, now = this.now()): Promise<number> {
    const rows = await this.deps.sql.query<RelayDrainRow>(
      `SELECT id, routing_ids, reason, attempts, completed_at
         FROM relay_drains
        WHERE completed_at IS NULL AND next_attempt_at <= $1
        ORDER BY next_attempt_at ASC
        LIMIT $2`,
      [now, limit],
    );
    let processed = 0;
    for (const row of rows.rows) {
      await this.processDrainRow(row, now);
      processed += 1;
    }
    return processed;
  }

  private async processDrainById(id: string, now: Date): Promise<void> {
    const result = await this.deps.sql.query<RelayDrainRow>(
      `SELECT id, routing_ids, reason, attempts, completed_at
         FROM relay_drains
        WHERE id = $1 AND completed_at IS NULL`,
      [id],
    );
    const row = result.rows[0];
    if (row !== undefined) await this.processDrainRow(row, now);
  }

  private async processDrainRow(row: RelayDrainRow, now: Date): Promise<void> {
    const values = Array.isArray(row.routing_ids)
      ? row.routing_ids
      : (JSON.parse(String(row.routing_ids)) as string[]);
    let routingIds: Buffer[];
    try {
      routingIds = values.map((value) => decodeRoutingId(value));
    } catch {
      // A malformed outbox row is quarantined by leaving it unprocessed.
      await this.deps.sql.query(
        `UPDATE relay_drains
            SET attempts = attempts + 1,
                next_attempt_at = $1
          WHERE id = $2`,
        [new Date(now.getTime() + 60 * 60 * 1000), row.id],
      );
      return;
    }
    if (
      !['account.delete', 'device.revoke', 'device.revoke_all', 'recovery.reset'].includes(
        row.reason,
      )
    ) {
      await this.deps.sql.query(
        `UPDATE relay_drains SET next_attempt_at = $1 WHERE id = $2`,
        [new Date(now.getTime() + 60 * 60 * 1000), row.id],
      );
      return;
    }

    try {
      await this.deps.relayRevoker.drain(routingIds, row.reason as RelayDrainReason);
      // The drain is complete. Keep no routing ids after successful delivery.
      await this.deps.sql.query(`DELETE FROM relay_drains WHERE id = $1`, [row.id]);
    } catch {
      const attempts = row.attempts + 1;
      const backoffSeconds = Math.min(60 * 2 ** Math.min(attempts, 6), 3600);
      await this.deps.sql.query(
        `UPDATE relay_drains
            SET attempts = $1, next_attempt_at = $2
          WHERE id = $3`,
        [attempts, new Date(now.getTime() + backoffSeconds * 1000), row.id],
      );
    }
  }

  private async createTicket(
    tx: Sql,
    accountId: string,
    purpose: 'register' | 'login' | 'recovery',
    now: Date,
  ): Promise<string> {
    const token = randomToken(32);
    const ttlSeconds = purpose === 'recovery'
      ? this.deps.config.recoveryTicketTtlSeconds
      : this.deps.config.flowTicketTtlSeconds;
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
    await tx.query(
      `INSERT INTO flow_tickets
         (token_hash, account_id, purpose, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [sha256(token), accountId, purpose, expiresAt, now],
    );
    return token;
  }

  private async loadTicket(
    sql: Sql,
    token: string,
    purpose: 'register' | 'login' | 'recovery',
    now: Date,
  ): Promise<{ accountId: string; purpose: string }> {
    return this.loadTicketAny(sql, token, [purpose], now);
  }

  private async loadTicketAny(
    sql: Sql,
    token: string,
    purposes: readonly ('register' | 'login' | 'recovery')[],
    now: Date,
  ): Promise<{ accountId: string; purpose: string }> {
    const result = await sql.query<{
      account_id: string;
      purpose: string;
      expires_at: Date | string;
      consumed_at: Date | string | null;
    }>(
      `SELECT account_id, purpose, expires_at, consumed_at
         FROM flow_tickets WHERE token_hash = $1`,
      [sha256(token)],
    );
    const row = result.rows[0];
    if (
      row === undefined ||
      !purposes.includes(row.purpose as 'register' | 'login' | 'recovery') ||
      row.consumed_at !== null ||
      new Date(row.expires_at).getTime() <= now.getTime()
    ) {
      throw new IdentityAuthError('invalid_flow_ticket');
    }
    return { accountId: row.account_id, purpose: row.purpose };
  }

  private async storeChallenge(
    sql: Sql,
    purpose: 'passkey_register' | 'passkey_login' | 'step_up',
    accountId: string | null,
    challenge: string,
    data: Record<string, unknown>,
    now: Date,
  ): Promise<string> {
    const id = randomUUID();
    const expiresAt = new Date(
      now.getTime() + this.deps.config.challengeTtlSeconds * 1000,
    );
    await sql.query(
      `INSERT INTO auth_challenges
         (id, purpose, account_id, challenge, data, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)`,
      [id, purpose, accountId, challenge, JSON.stringify(data), expiresAt, now],
    );
    return id;
  }

  private async loadChallenge(
    sql: Sql,
    id: string,
    purpose: 'passkey_register' | 'passkey_login' | 'step_up',
    now: Date,
  ): Promise<ChallengeRow> {
    const result = await sql.query<ChallengeRow>(
      `SELECT id, purpose, account_id, challenge, data, expires_at, consumed_at
         FROM auth_challenges WHERE id = $1`,
      [id],
    );
    const row = result.rows[0];
    if (
      row === undefined ||
      row.purpose !== purpose ||
      row.consumed_at !== null ||
      new Date(row.expires_at).getTime() <= now.getTime()
    ) {
      throw new IdentityAuthError('invalid_challenge');
    }
    return row;
  }

  private async credentialsFor(sql: Sql, accountId: string): Promise<
    Array<{
      id: string;
      transports: string[];
      publicKey: Buffer;
      counter: number;
    }>
  > {
    const result = await sql.query<{
      credential_id: Uint8Array;
      public_key: Uint8Array;
      sign_count: string | number;
      transports: string[] | null;
    }>(
      `SELECT credential_id, public_key, sign_count, transports
         FROM webauthn_credentials WHERE account_id = $1`,
      [accountId],
    );
    return result.rows.map((row) => ({
      id: base64urlEncode(row.credential_id),
      transports: row.transports ?? [],
      publicKey: Buffer.from(row.public_key),
      counter: Number(row.sign_count),
    }));
  }

  private async requireActiveDevice(
    sql: Sql,
    auth: AuthContext,
    now: Date,
  ): Promise<DeviceRow> {
    const row = await this.requireDevice(sql, auth, now);
    if (row.status !== 'active' || !auth.scopes.has('session')) {
      throw new IdentityAuthError('active_device_required');
    }
    return row;
  }

  private async requireDevice(
    sql: Sql,
    auth: AuthContext,
    now: Date,
  ): Promise<DeviceRow> {
    const result = await sql.query<DeviceRow>(
      `SELECT id, account_id, routing_id, signal_device_id, registration_id,
              dpop_thumbprint, platform, device_name_enc, device_name_key_id,
              status, trusted_at, last_seen_at, created_at
         FROM devices WHERE id = $1 AND account_id = $2`,
      [auth.deviceId, auth.accountId],
    );
    const row = result.rows[0];
    if (
      row === undefined ||
      row.status === 'revoked' ||
      row.dpop_thumbprint !== auth.dpopThumbprint
    ) {
      throw new IdentityAuthError('device_required');
    }
    void now;
    return row;
  }

  private async verifyStepUpToken(
    tx: Sql,
    token: string,
    action: string,
    now: Date,
  ): Promise<z.infer<typeof StepUpClaimsSchema> & { jti: string }> {
    let payload: Record<string, unknown>;
    try {
      const verified = await jwtVerify(token, await this.jwksPromise, {
        issuer: this.deps.config.issuer,
        audience: `${this.deps.config.audience}:step-up`,
        algorithms: ['ES256'],
        typ: 'step+jwt',
        clockTolerance: 10,
        currentDate: now,
      });
      payload = verified.payload as Record<string, unknown>;
    } catch {
      throw new IdentityAuthError('invalid_step_up_token');
    }
    const parsed = StepUpClaimsSchema.safeParse(payload);
    if (!parsed.success || parsed.data.action !== action) {
      throw new IdentityAuthError('invalid_step_up_token');
    }
    const grant = await tx.query<{ jti: string }>(
      `UPDATE step_up_grants
          SET used_at = $1
        WHERE jti = $2 AND action = $3 AND used_at IS NULL AND expires_at > $4
        RETURNING jti`,
      [now, parsed.data.jti, action, now],
    );
    if (grant.rows.length === 0) {
      throw new IdentityAuthError('step_up_already_used');
    }
    return parsed.data;
  }
}

function uuidToBytes(uuid: string): Buffer {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(uuid)) {
    throw new IdentityInputError('invalid_uuid');
  }
  return Buffer.from(uuid.replaceAll('-', ''), 'hex');
}

function aaguidBytes(aaguid: string): Buffer {
  const hex = aaguid.replaceAll('-', '');
  if (/^[0-9a-f]{32}$/iu.test(hex)) return Buffer.from(hex, 'hex');
  return Buffer.alloc(16);
}

function validatePreKey(
  key: DevicePreKeyInput,
  kind: 'signed' | 'kyber' | 'otk',
): void {
  if (!Number.isInteger(key.id) || key.id < 0 || key.id > 0x7fffffff) {
    throw new IdentityInputError('invalid_prekey_id');
  }
  const publicKey = base64urlDecode(key.publicKey, 4096);
  if (publicKey.length === 0) throw new IdentityInputError('invalid_prekey');
  if (kind === 'signed' || kind === 'kyber') {
    if (key.signature === undefined) throw new IdentityInputError('missing_prekey_signature');
    const signature = base64urlDecode(key.signature, 4096);
    if (signature.length < 32) throw new IdentityInputError('invalid_prekey_signature');
  } else if (key.signature !== undefined) {
    base64urlDecode(key.signature, 4096);
  }
}

function assertStepUpAction(action: string): void {
  if (!ALLOWED_STEP_UP_ACTIONS.has(action)) {
    throw new IdentityInputError('invalid_step_up_action');
  }
}

function requireStepUpBinding(
  claims: { sub: string; device_id: string },
  auth: AuthContext,
): void {
  if (claims.sub !== auth.accountId || claims.device_id !== auth.deviceId) {
    throw new IdentityAuthError('step_up_binding_mismatch');
  }
}

export type { AuthContext };
