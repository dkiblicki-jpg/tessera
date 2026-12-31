import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import {
  SignJWT,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
} from 'jose';
import type {
  EncryptedField,
  KeyService,
  JwtSigningInput,
} from '../src/identity/kms.js';

type KeyLike = Awaited<ReturnType<typeof importJWK>>;

function b64u(value: Buffer | Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

/**
 * Test-only KeyService. It uses real AES-GCM, HMAC-SHA256 and ES256, but
 * generates ephemeral keys per process. It must never be used in production
 * (the production startup requires an HSM/KMS-backed implementation).
 */
export class EphemeralKeyService implements KeyService {
  readonly signingKeyId = 'test-es256';
  private readonly encryptionKey = randomBytes(32);
  private readonly hmacKey = randomBytes(32);
  private keyPairPromise: Promise<{
    privateKey: KeyLike;
    publicKey: KeyLike;
  }>;

  constructor() {
    this.keyPairPromise = generateKeyPair('ES256', { extractable: true });
  }

  async encryptField(plaintext: Buffer, aad: string): Promise<EncryptedField> {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.encryptionKey, nonce);
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      ciphertext: Buffer.concat([Buffer.from([1]), nonce, tag, ciphertext]),
      keyId: 'test-encryption',
    };
  }

  async decryptField(field: EncryptedField, aad: string): Promise<Buffer> {
    if (field.keyId !== 'test-encryption') throw new Error('unknown key');
    const blob = field.ciphertext;
    if (blob.length < 1 + 12 + 16) throw new Error('invalid ciphertext');
    const version = blob[0];
    if (version !== 1) throw new Error('unsupported version');
    const nonce = blob.subarray(1, 13);
    const tag = blob.subarray(13, 29);
    const ciphertext = blob.subarray(29);
    const decipher = createDecipheriv('aes-256-gcm', this.encryptionKey, nonce);
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  async hmac(data: Buffer, purpose: string): Promise<Buffer> {
    return createHmac('sha256', this.hmacKey)
      .update(Buffer.from(purpose, 'utf8'))
      .update(Buffer.from([0]))
      .update(data)
      .digest();
  }

  async signJwt(input: JwtSigningInput): Promise<string> {
    const { privateKey } = await this.keyPairPromise;
    const jwt = new SignJWT(input.payload).setProtectedHeader({
      alg: 'ES256',
      kid: this.signingKeyId,
      ...input.protectedHeader,
    });
    return jwt.sign(privateKey);
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    const { publicKey } = await this.keyPairPromise;
    const publicJwk = await exportJWK(publicKey);
    publicJwk.kid = this.signingKeyId;
    publicJwk.alg = 'ES256';
    publicJwk.use = 'sig';
    return { keys: [publicJwk] };
  }
}

export function randomCode(): string {
  return String(randomBytes(4).readUInt32BE(0) % 1_000_000).padStart(6, '0');
}

export { b64u };
