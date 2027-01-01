import { readFileSync } from 'node:fs';
import {
  CachedRevocationList,
  verifyAndroidKeyAttestation,
  type AndroidBootState,
  type AndroidKeyAttestationOptions,
  type AndroidKeyAttestationResult,
  type AndroidSecurityLevel,
  type RevocationList,
} from '@attestkit/verifier';
import { AttestationError, type AttestationVerifier } from './attestation.js';
import type { Platform } from './types.js';

export interface AndroidKeyAttestationVerifierConfig {
  readonly trustedRoots: readonly string[];
  readonly packageName: string;
  readonly signingCertDigests: readonly string[];
  readonly revocationList: RevocationList | CachedRevocationList | false;
  readonly allowedSecurityLevels?: readonly AndroidSecurityLevel[];
  readonly allowedBootStates?: readonly AndroidBootState[];
  readonly requireLockedBootloader?: boolean;
  readonly minOsPatchLevel?: number;
  /** Test seam; production uses the library verifier. */
  readonly verifyImpl?: typeof verifyAndroidKeyAttestation;
}

/**
 * Verifies an Android Keystore key-attestation certificate chain. The token is
 * JSON `{certificate_chain: [base64url DER, ...]}` produced by the app; the
 * challenge is bound as raw UTF-8 ticket bytes.
 */
export class AndroidKeyAttestationVerifier implements AttestationVerifier {
  private readonly verifyImpl: typeof verifyAndroidKeyAttestation;

  constructor(private readonly config: AndroidKeyAttestationVerifierConfig) {
    if (config.trustedRoots.length === 0) {
      throw new Error('android_key_attestation_roots_required');
    }
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/u.test(config.packageName)) {
      throw new Error('invalid_android_key_attestation_package_name');
    }
    if (
      config.signingCertDigests.length === 0 ||
      config.signingCertDigests.some((digest) => !/^[0-9a-fA-F:]{95}$/u.test(digest))
    ) {
      throw new Error('invalid_android_key_attestation_signing_digest');
    }
    this.verifyImpl = config.verifyImpl ?? verifyAndroidKeyAttestation;
  }

  private async revocation(): Promise<RevocationList | false> {
    if (this.config.revocationList === false) return false;
    if (this.config.revocationList instanceof CachedRevocationList) {
      return this.config.revocationList.get();
    }
    return this.config.revocationList;
  }

  async verify(
    token: string,
    platform: Platform,
    challenge: string,
    now: Date,
  ): Promise<void> {
    if (platform !== 'android') {
      throw new AttestationError('android_key_attestation_platform_mismatch');
    }
    let parsed: { certificate_chain?: unknown };
    try {
      parsed = JSON.parse(token) as { certificate_chain?: unknown };
    } catch {
      throw new AttestationError('android_key_attestation_token_invalid');
    }
    if (
      !Array.isArray(parsed.certificate_chain) ||
      parsed.certificate_chain.length < 2 ||
      parsed.certificate_chain.length > 16 ||
      parsed.certificate_chain.some(
        (entry) => typeof entry !== 'string' || entry.length < 100,
      )
    ) {
      throw new AttestationError('android_key_attestation_token_invalid');
    }
    let revocationList: RevocationList | false;
    try {
      revocationList = await this.revocation();
    } catch {
      throw new AttestationError('android_key_attestation_revocation_unavailable');
    }
    const options: AndroidKeyAttestationOptions = {
      certificateChain: parsed.certificate_chain as string[],
      challenge: Buffer.from(challenge, 'utf8'),
      trustedRoots: [...this.config.trustedRoots],
      packageName: this.config.packageName,
      signingCertDigests: [...this.config.signingCertDigests],
      revocationList,
      ...(this.config.allowedSecurityLevels === undefined
        ? {}
        : { allowedSecurityLevels: [...this.config.allowedSecurityLevels] }),
      ...(this.config.allowedBootStates === undefined
        ? {}
        : { allowedBootStates: [...this.config.allowedBootStates] }),
      ...(this.config.requireLockedBootloader === undefined
        ? {}
        : { requireLockedBootloader: this.config.requireLockedBootloader }),
      ...(this.config.minOsPatchLevel === undefined
        ? {}
        : { minOsPatchLevel: this.config.minOsPatchLevel }),
      now,
    };
    let result: AndroidKeyAttestationResult;
    try {
      result = this.verifyImpl(options);
    } catch {
      throw new AttestationError('android_key_attestation_failed');
    }
    if (!result.publicKeyPem.includes('BEGIN PUBLIC KEY')) {
      throw new AttestationError('android_key_attestation_failed');
    }
  }
}

export function loadAndroidKeyAttestationRoots(path: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new Error('android_key_attestation_roots_unreadable');
  }
  if (
    !Array.isArray(parsed) ||
    parsed.length === 0 ||
    parsed.some((entry) => typeof entry !== 'string' || !entry.includes('BEGIN CERTIFICATE'))
  ) {
    throw new Error('android_key_attestation_roots_invalid');
  }
  return parsed as string[];
}
