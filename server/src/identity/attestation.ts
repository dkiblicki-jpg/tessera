import { createHash } from 'node:crypto';
import { JWT } from 'google-auth-library';
import { verifyAttestation as verifyAppleAttestation } from 'node-app-attest';
import type { Platform } from './types.js';

export interface AttestationVerifier {
  verify(
    token: string,
    platform: Platform,
    challenge: string,
    now: Date,
  ): Promise<void>;
}

export class AttestationError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'AttestationError';
  }
}

export interface PlayIntegrityConfig {
  readonly packageName: string;
  readonly clientEmail: string;
  readonly privateKey: string;
  readonly maxAgeSeconds?: number;
  readonly fetchImpl?: typeof fetch;
  readonly accessTokenProvider?: () => Promise<string>;
}

/**
 * Production Play Integrity verifier. The client sends the Play Integrity
 * token; this server calls Google's decodeIntegrityToken, then requires the
 * request package name, a PLAY_RECOGNIZED app, MEETS_DEVICE_INTEGRITY and a
 * recent request timestamp. It does not accept a client-supplied verdict.
 */
export class PlayIntegrityVerifier implements AttestationVerifier {
  private readonly fetchImpl: typeof fetch;
  private readonly accessTokenProvider: () => Promise<string>;
  private readonly maxAgeMs: number;
  private readonly endpoint: string;

  constructor(private readonly config: PlayIntegrityConfig) {
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/u.test(config.packageName)) {
      throw new Error('invalid_play_integrity_package_name');
    }
    if (!config.clientEmail.includes('@')) {
      throw new Error('invalid_play_integrity_client_email');
    }
    if (!config.privateKey.includes('PRIVATE KEY')) {
      throw new Error('invalid_play_integrity_private_key');
    }
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.maxAgeMs = (config.maxAgeSeconds ?? 10 * 60) * 1000;
    this.endpoint =
      `https://playintegrity.googleapis.com/v1/${encodeURIComponent(config.packageName)}` +
      ':decodeIntegrityToken';
    if (config.accessTokenProvider !== undefined) {
      this.accessTokenProvider = config.accessTokenProvider;
    } else {
      const jwt = new JWT({
        email: config.clientEmail,
        key: config.privateKey,
        scopes: ['https://www.googleapis.com/auth/playintegrity'],
      });
      this.accessTokenProvider = async () => {
        const token = await jwt.getAccessToken();
        if (token.token === null || token.token === undefined) {
          throw new AttestationError('play_integrity_access_token_unavailable');
        }
        return token.token;
      };
    }
  }

  async verify(
    token: string,
    platform: Platform,
    challenge: string,
    now: Date,
  ): Promise<void> {
    if (platform !== 'android') {
      throw new AttestationError('play_integrity_platform_mismatch');
    }
    if (token.length < 20 || token.length > 20_000) {
      throw new AttestationError('play_integrity_token_invalid');
    }
    const accessToken = await this.accessTokenProvider();
    const response = await this.fetchImpl(this.endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${accessToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ integrity_token: token }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      throw new AttestationError('play_integrity_http');
    }
    const body = (await response.json()) as {
      tokenPayloadExternal?: {
        requestDetails?: {
          requestPackageName?: unknown;
          requestHash?: unknown;
          nonce?: unknown;
          timestampMillis?: unknown;
        };
        appIntegrity?: { appRecognitionVerdict?: unknown };
        deviceIntegrity?: { deviceRecognitionVerdict?: unknown };
      };
    };
    const payload = body.tokenPayloadExternal;
    const request = payload?.requestDetails;
    const app = payload?.appIntegrity;
    const device = payload?.deviceIntegrity;
    if (request?.requestPackageName !== this.config.packageName) {
      throw new AttestationError('play_integrity_package_mismatch');
    }
    const expectedChallengeHash = createHash('sha256')
      .update(challenge, 'utf8')
      .digest('base64url');
    // Standard IntegrityTokenRequest.setNonce returns requestDetails.nonce;
    // classic requests use requestHash. Accept either field, but it must match
    // the one-time ticket-derived value.
    const presentedChallengeHash =
      request.requestHash ?? request.nonce;
    if (presentedChallengeHash !== expectedChallengeHash) {
      throw new AttestationError('play_integrity_challenge_mismatch');
    }
    if (app?.appRecognitionVerdict !== 'PLAY_RECOGNIZED') {
      throw new AttestationError('play_integrity_app_unrecognized');
    }
    const verdicts = device?.deviceRecognitionVerdict;
    if (
      !Array.isArray(verdicts) ||
      !verdicts.includes('MEETS_DEVICE_INTEGRITY')
    ) {
      throw new AttestationError('play_integrity_device_failed');
    }
    const timestampMillis = Number(request.timestampMillis);
    if (!Number.isFinite(timestampMillis)) {
      throw new AttestationError('play_integrity_timestamp_invalid');
    }
    const age = now.getTime() - timestampMillis;
    if (age > this.maxAgeMs || age < -60_000) {
      throw new AttestationError('play_integrity_timestamp_stale');
    }
  }
}

export interface AppAttestConfig {
  readonly bundleIdentifier: string;
  readonly teamIdentifier: string;
  readonly allowDevelopmentEnvironment?: boolean;
  readonly verifyImpl?: typeof verifyAppleAttestation;
}

/**
 * Apple App Attest attestation verifier. The iOS client sends a JSON token
 * {keyId, attestation(base64)} and the one-time challenge (the auth ticket).
 * A fresh App Attest key is generated per registration/login flow; the server
 * verifies the Apple attestation object and does not accept a client verdict.
 */
export class AppAttestVerifier implements AttestationVerifier {
  private readonly verifyImpl: typeof verifyAppleAttestation;

  constructor(private readonly config: AppAttestConfig) {
    if (!/^[A-Za-z0-9.-]{1,155}$/u.test(config.bundleIdentifier)) {
      throw new Error('invalid_app_attest_bundle_identifier');
    }
    if (!/^[A-Z0-9]{10}$/u.test(config.teamIdentifier)) {
      throw new Error('invalid_app_attest_team_identifier');
    }
    this.verifyImpl = config.verifyImpl ?? verifyAppleAttestation;
  }

  async verify(
    token: string,
    platform: Platform,
    challenge: string,
    _now: Date,
  ): Promise<void> {
    if (platform !== 'ios') {
      throw new AttestationError('app_attest_platform_mismatch');
    }
    let parsed: { keyId?: unknown; attestation?: unknown };
    try {
      parsed = JSON.parse(token) as { keyId?: unknown; attestation?: unknown };
    } catch {
      throw new AttestationError('app_attest_token_invalid');
    }
    if (
      typeof parsed.keyId !== 'string' ||
      parsed.keyId.length < 20 ||
      typeof parsed.attestation !== 'string' ||
      parsed.attestation.length < 20
    ) {
      throw new AttestationError('app_attest_token_invalid');
    }
    try {
      this.verifyImpl({
        attestation: Buffer.from(parsed.attestation, 'base64'),
        challenge,
        keyId: parsed.keyId,
        bundleIdentifier: this.config.bundleIdentifier,
        teamIdentifier: this.config.teamIdentifier,
        allowDevelopmentEnvironment:
          this.config.allowDevelopmentEnvironment === true,
      });
    } catch {
      throw new AttestationError('app_attest_failed');
    }
  }
}

/** Selects Play Integrity for Android and App Attest for iOS. */
export class CompositeAttestationVerifier implements AttestationVerifier {
  constructor(
    private readonly android: AttestationVerifier,
    private readonly ios: AttestationVerifier,
  ) {}

  async verify(
    token: string,
    platform: Platform,
    challenge: string,
    now: Date,
  ): Promise<void> {
    if (platform === 'android') {
      return this.android.verify(token, platform, challenge, now);
    }
    if (platform === 'ios') {
      return this.ios.verify(token, platform, challenge, now);
    }
    throw new AttestationError('unsupported_attestation_platform');
  }
}
