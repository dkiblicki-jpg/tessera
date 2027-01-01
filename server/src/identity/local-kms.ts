import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  createSign,
  hkdfSync,
  randomBytes,
  type KeyObject,
} from 'node:crypto';
import { exportJWK, type JWK } from 'jose';
import type {
  EncryptedField,
  JwtSigningInput,
  KeyService,
} from './kms.js';

const FIELD_VERSION = 1;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

export interface LocalKmsConfig {
  /** 32-byte organization master key from a root-only file/HSM. */
  readonly masterKey: Buffer;
  readonly fieldKeyId: string;
  readonly hmacKeyId: string;
  readonly signingKeyId: string;
  readonly jwtPrivateKey: KeyObject;
  readonly jwtPublicKey: KeyObject;
}

/**
 * On-prem KeyService for a single organization. The master key is supplied by
 * the installer; no private key is persisted or logged by this class.
 *
 * This is the pilot local-KMS implementation. Production deployments should
 * replace it with an HSM/customer KMS adapter; the KeyService contract is the
 * same, so the server and tests do not depend on the storage backend.
 */
export class LocalKmsKeyService implements KeyService {
  readonly signingKeyId: string;
  private readonly fieldKey: Buffer;
  private readonly hmacKey: Buffer;
  private readonly fieldKeyId: string;
  private jwksCache?: Promise<{ keys: JWK[] }>;

  constructor(private readonly config: LocalKmsConfig) {
    if (config.masterKey.length !== 32) {
      throw new Error('local_kms_master_key_must_be_32_bytes');
    }
    if (
      config.fieldKeyId.trim() === '' ||
      config.hmacKeyId.trim() === '' ||
      config.signingKeyId.trim() === ''
    ) {
      throw new Error('local_kms_key_ids_required');
    }
    this.signingKeyId = config.signingKeyId;
    this.fieldKeyId = config.fieldKeyId;
    this.fieldKey = deriveKey(config.masterKey, 'tessera.local-kms.v1.field');
    this.hmacKey = deriveKey(config.masterKey, 'tessera.local-kms.v1.hmac');
  }

  async encryptField(plaintext: Buffer, aad: string): Promise<EncryptedField> {
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.fieldKey, nonce);
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      ciphertext: Buffer.concat([
        Buffer.from([FIELD_VERSION]),
        nonce,
        tag,
        ciphertext,
      ]),
      keyId: this.fieldKeyId,
    };
  }

  async decryptField(field: EncryptedField, aad: string): Promise<Buffer> {
    if (field.keyId !== this.fieldKeyId) {
      throw new Error('local_kms_key_mismatch');
    }
    if (field.ciphertext.length < 1 + NONCE_BYTES + TAG_BYTES) {
      throw new Error('local_kms_ciphertext_invalid');
    }
    if (field.ciphertext[0] !== FIELD_VERSION) {
      throw new Error('local_kms_ciphertext_version');
    }
    const nonce = field.ciphertext.subarray(1, 1 + NONCE_BYTES);
    const tag = field.ciphertext.subarray(
      1 + NONCE_BYTES,
      1 + NONCE_BYTES + TAG_BYTES,
    );
    const ciphertext = field.ciphertext.subarray(1 + NONCE_BYTES + TAG_BYTES);
    const decipher = createDecipheriv('aes-256-gcm', this.fieldKey, nonce);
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
    const header = {
      ...input.protectedHeader,
      alg: 'ES256',
      kid: this.config.signingKeyId,
    };
    const encodedHeader = Buffer.from(JSON.stringify(header), 'utf8').toString(
      'base64url',
    );
    const encodedPayload = Buffer.from(JSON.stringify(input.payload), 'utf8')
      .toString('base64url');
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signature = createSign('SHA256')
      .update(signingInput)
      .sign({ key: this.config.jwtPrivateKey, dsaEncoding: 'ieee-p1363' });
    return `${signingInput}.${signature.toString('base64url')}`;
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    if (this.jwksCache === undefined) {
      this.jwksCache = (async () => {
        const jwk = await exportJWK(this.config.jwtPublicKey);
        jwk.kid = this.config.signingKeyId;
        jwk.alg = 'ES256';
        jwk.use = 'sig';
        return { keys: [jwk] };
      })();
    }
    return this.jwksCache;
  }
}

function deriveKey(masterKey: Buffer, info: string): Buffer {
  return Buffer.from(
    hkdfSync(
      'sha256',
      masterKey,
      Buffer.alloc(0),
      Buffer.from(info, 'utf8'),
      32,
    ),
  );
}
