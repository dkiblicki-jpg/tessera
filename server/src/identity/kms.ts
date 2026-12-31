import type { JWK } from 'jose';

export interface EncryptedField {
  readonly ciphertext: Buffer;
  readonly keyId: string;
}

export interface JwtSigningInput {
  readonly protectedHeader: Record<string, unknown>;
  readonly payload: Record<string, unknown>;
}

/**
 * Production deployments implement this interface with AWS KMS or another
 * FIPS/HSM-backed service. No plaintext key material may be persisted by an
 * implementation. Test implementations generate ephemeral keys per process.
 */
export interface KeyService {
  encryptField(plaintext: Buffer, aad: string): Promise<EncryptedField>;
  decryptField(field: EncryptedField, aad: string): Promise<Buffer>;
  hmac(data: Buffer, purpose: string): Promise<Buffer>;
  signJwt(input: JwtSigningInput): Promise<string>;
  jwks(): Promise<{ keys: JWK[] }>;
  readonly signingKeyId: string;
}
