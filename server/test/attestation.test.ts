import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type {
  VerifyAttestationParams,
  VerifyAttestationResult,
} from 'node-app-attest';
import {
  AppAttestVerifier,
  AttestationError,
  CompositeAttestationVerifier,
  PlayIntegrityVerifier,
} from '../src/identity/attestation.js';

const now = new Date('2030-01-01T00:00:00.000Z');
const token = 'a'.repeat(100);

function payload(overrides: {
  packageName?: string;
  nonce?: string;
  appVerdict?: string;
  deviceVerdicts?: string[];
  timestampMillis?: number;
} = {}) {
  return {
    tokenPayloadExternal: {
      requestDetails: {
        requestPackageName: overrides.packageName ?? 'com.tessera.app',
        nonce:
          overrides.nonce ??
          createHash('sha256').update('challenge', 'utf8').digest('base64url'),
        timestampMillis: String(
          overrides.timestampMillis ?? now.getTime(),
        ),
      },
      appIntegrity: {
        appRecognitionVerdict: overrides.appVerdict ?? 'PLAY_RECOGNIZED',
      },
      deviceIntegrity: {
        deviceRecognitionVerdict:
          overrides.deviceVerdicts ?? ['MEETS_DEVICE_INTEGRITY'],
      },
    },
  };
}

function verifier(
  body: unknown,
  status = 200,
): PlayIntegrityVerifier {
  return new PlayIntegrityVerifier({
    packageName: 'com.tessera.app',
    clientEmail: 'play-integrity@example.iam.gserviceaccount.com',
    privateKey: '-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----',
    accessTokenProvider: async () => 'access-token',
    fetchImpl: async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      }),
  });
}

const appToken = JSON.stringify({
  keyId: 'k'.repeat(40),
  attestation: Buffer.from('attestation-object-payload').toString('base64'),
});

function appVerifier(
  verifyImpl: (params: VerifyAttestationParams) => VerifyAttestationResult = (
    params,
  ) => ({
    keyId: params.keyId,
    publicKey: 'test-public-key',
    receipt: Buffer.alloc(0),
    environment: 'production',
  }),
): AppAttestVerifier {
  return new AppAttestVerifier({
    bundleIdentifier: 'com.tessera.app',
    teamIdentifier: 'ABCDE12345',
    verifyImpl,
  });
}

describe('Play Integrity verifier', () => {
  it('accepts a recent PLAY_RECOGNIZED token for an intact device', async () => {
    await expect(
      verifier(payload()).verify(token, 'android', 'challenge', now),
    ).resolves.toBeUndefined();
  });

  it('rejects another package, app, device verdict or stale timestamp', async () => {
    await expect(
      verifier(payload({ packageName: 'com.other.app' })).verify(
        token,
        'android',
        'challenge',
        now,
      ),
    ).rejects.toBeInstanceOf(AttestationError);
    await expect(
      verifier(payload({ appVerdict: 'UNRECOGNIZED_VERSION' })).verify(
        token,
        'android',
        'challenge',
        now,
      ),
    ).rejects.toBeInstanceOf(AttestationError);
    await expect(
      verifier(payload({ nonce: 'wrong-nonce' })).verify(
        token,
        'android',
        'challenge',
        now,
      ),
    ).rejects.toBeInstanceOf(AttestationError);
    await expect(
      verifier(payload({ deviceVerdicts: ['MEETS_BASIC_INTEGRITY'] })).verify(
        token,
        'android',
        'challenge',
        now,
      ),
    ).rejects.toBeInstanceOf(AttestationError);
    await expect(
      verifier(payload({ timestampMillis: now.getTime() - 600_001 })).verify(
        token,
        'android',
        'challenge',
        now,
      ),
    ).rejects.toBeInstanceOf(AttestationError);
  });

  it('rejects a non-200 Google response', async () => {
    await expect(
      verifier({ error: 'unavailable' }, 503).verify(
        token,
        'android',
        'challenge',
        now,
      ),
    ).rejects.toBeInstanceOf(AttestationError);
  });
});

describe('Apple App Attest verifier', () => {
  it('accepts a valid attestation and binds the challenge', async () => {
    let captured: VerifyAttestationParams | undefined;
    const verifierInstance = appVerifier((params) => {
      captured = params;
      return {
        keyId: params.keyId,
        publicKey: 'test-public-key',
        receipt: Buffer.alloc(0),
        environment: 'production',
      };
    });

    await expect(
      verifierInstance.verify(appToken, 'ios', 'ticket-123', now),
    ).resolves.toBeUndefined();
    expect(captured?.keyId).toBe('k'.repeat(40));
    expect(captured?.challenge).toBe('ticket-123');
    expect(captured?.allowDevelopmentEnvironment).toBe(false);
  });

  it('rejects invalid JSON, a bad library verdict, wrong platform and bad config', async () => {
    await expect(
      appVerifier().verify('not-json', 'ios', 'ticket', now),
    ).rejects.toBeInstanceOf(AttestationError);
    await expect(
      appVerifier().verify(appToken, 'android', 'ticket', now),
    ).rejects.toBeInstanceOf(AttestationError);
    await expect(
      appVerifier(() => {
        throw new Error('invalid');
      }).verify(appToken, 'ios', 'ticket', now),
    ).rejects.toBeInstanceOf(AttestationError);
    expect(
      () =>
        new AppAttestVerifier({
          bundleIdentifier: 'invalid bundle',
          teamIdentifier: 'ABCDE12345',
        }),
    ).toThrow();
  });
});

describe('composite attestation verifier', () => {
  it('routes Android to Play Integrity and iOS to App Attest', async () => {
    const calls: string[] = [];
    const platformVerifier = (name: string) => ({
      verify: async (
        _token: string,
        _platform: 'android' | 'ios',
        _challenge: string,
        _now: Date,
      ) => {
        calls.push(name);
      },
    });
    const composite = new CompositeAttestationVerifier(
      platformVerifier('android'),
      platformVerifier('ios'),
    );
    await composite.verify('token', 'android', 'challenge', now);
    await composite.verify('token', 'ios', 'challenge', now);
    expect(calls).toEqual(['android', 'ios']);
  });
});
