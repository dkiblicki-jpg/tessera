import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AndroidKeyAttestationVerifier,
  loadAndroidKeyAttestationRoots,
} from '../src/identity/android-key-attestation.js';
import type { AndroidKeyAttestationResult } from '@attestkit/verifier';
import { createAndroidAttestationFixture } from './android-key-attestation-fixture.js';

const digest = `${'AA:'.repeat(31)}AA`;

function result(): AndroidKeyAttestationResult {
  return {
    publicKeyPem: '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----',
    attestationVersion: 3,
    securityLevel: 'TrustedEnvironment',
    bootState: 'Verified',
    deviceLocked: true,
    packageNames: ['com.tessera.app'],
    signingCertDigests: [digest],
    appIdTrusted: true,
    userAuth: { required: false },
  };
}

describe('AndroidKeyAttestationVerifier', () => {
  it('parses the chain, binds the raw challenge and delegates verification', async () => {
    let capturedChallenge: Buffer | undefined;
    let capturedChain: unknown;
    const verifier = new AndroidKeyAttestationVerifier({
      trustedRoots: ['-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----'],
      packageName: 'com.tessera.app',
      signingCertDigests: [digest],
      revocationList: false,
      verifyImpl: (options) => {
        capturedChallenge = Buffer.from(options.challenge as Uint8Array);
        capturedChain = options.certificateChain;
        return result();
      },
    });
    const token = JSON.stringify({
      certificate_chain: ['A'.repeat(120), 'B'.repeat(120)],
    });
    await verifier.verify(token, 'android', 'ticket-challenge', new Date());
    expect(capturedChallenge?.toString('utf8')).toBe('ticket-challenge');
    expect(capturedChain).toEqual(['A'.repeat(120), 'B'.repeat(120)]);
  });

  it('rejects malformed tokens and non-Android platforms', async () => {
    const verifier = new AndroidKeyAttestationVerifier({
      trustedRoots: ['-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----'],
      packageName: 'com.tessera.app',
      signingCertDigests: [digest],
      revocationList: false,
      verifyImpl: () => result(),
    });
    await expect(
      verifier.verify('{}', 'android', 'challenge', new Date()),
    ).rejects.toMatchObject({ code: 'android_key_attestation_token_invalid' });
    await expect(
      verifier.verify(
        JSON.stringify({ certificate_chain: ['A'.repeat(120), 'B'.repeat(120)] }),
        'ios',
        'challenge',
        new Date(),
      ),
    ).rejects.toMatchObject({ code: 'android_key_attestation_platform_mismatch' });
  });

  it('accepts a real synthetic Android Keystore chain and rejects a wrong challenge', async () => {
    const challenge = 'ticket-challenge';
    const digestBytes = Buffer.alloc(32, 0xab);
    const signingDigest = digestBytes
      .toString('hex')
      .toUpperCase()
      .match(/../gu)!
      .join(':');
    const fixture = await createAndroidAttestationFixture({
      challenge,
      packageName: 'com.tessera.app',
      signingDigest: digestBytes,
    });
    const verifier = new AndroidKeyAttestationVerifier({
      trustedRoots: [fixture.rootPem],
      packageName: 'com.tessera.app',
      signingCertDigests: [signingDigest],
      revocationList: false,
    });
    const token = JSON.stringify({ certificate_chain: fixture.chain });
    await expect(
      verifier.verify(token, 'android', challenge, new Date()),
    ).resolves.toBeUndefined();
    await expect(
      verifier.verify(token, 'android', 'different-challenge', new Date()),
    ).rejects.toMatchObject({ code: 'android_key_attestation_failed' });
  });

  it('loads the pinned Google root set', () => {
    const roots = loadAndroidKeyAttestationRoots(
      fileURLToPath(
        new URL(
          '../certs/android-key-attestation-roots/google-attestation-roots.json',
          import.meta.url,
        ),
      ),
    );
    expect(roots.length).toBeGreaterThanOrEqual(2);
    expect(roots.every((root) => root.includes('BEGIN CERTIFICATE'))).toBe(true);
  });
});
