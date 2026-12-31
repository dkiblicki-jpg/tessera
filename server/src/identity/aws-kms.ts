import {
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  randomBytes,
} from 'node:crypto';
import {
  DecryptCommand,
  GenerateDataKeyCommand,
  GenerateMacCommand,
  GetPublicKeyCommand,
  SignCommand,
  type KMSClient,
} from '@aws-sdk/client-kms';
import { exportJWK, type JWK } from 'jose';
import type {
  EncryptedField,
  JwtSigningInput,
  KeyService,
} from './kms.js';

const VERSION = 2;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + 2;

export interface KmsClientLike {
  send(command: unknown): Promise<unknown>;
}

/**
 * Narrow KMS field-encryption adapter. The push service needs only to decrypt
 * device push tokens, so it must not be given signing/HMAC key privileges.
 */
export class AwsKmsFieldCipher {
  constructor(
    private readonly client: KmsClientLike,
    private readonly keyId: string,
  ) {}

  async encryptField(plaintext: Buffer, aad: string): Promise<EncryptedField> {
    const generated = (await this.client.send(
      new GenerateDataKeyCommand({
        KeyId: this.keyId,
        KeySpec: 'AES_256',
        EncryptionContext: { purpose: aad },
      }),
    )) as { Plaintext?: Uint8Array; CiphertextBlob?: Uint8Array };
    if (generated.Plaintext === undefined || generated.CiphertextBlob === undefined) {
      throw new Error('kms_generate_data_key_failed');
    }
    const dataKey = Buffer.from(generated.Plaintext);
    try {
      const nonce = randomBytes(NONCE_BYTES);
      const cipher = createCipheriv('aes-256-gcm', dataKey, nonce);
      cipher.setAAD(Buffer.from(aad, 'utf8'));
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      const wrapped = Buffer.from(generated.CiphertextBlob);
      if (wrapped.length > 0xffff) throw new Error('kms_data_key_too_large');
      const header = Buffer.alloc(HEADER_BYTES);
      header[0] = VERSION;
      header.writeUInt16BE(wrapped.length, 1);
      return {
        ciphertext: Buffer.concat([header, wrapped, nonce, tag, ciphertext]),
        keyId: this.keyId,
      };
    } finally {
      dataKey.fill(0);
    }
  }

  async decryptField(field: EncryptedField, aad: string): Promise<Buffer> {
    if (field.keyId !== this.keyId) throw new Error('kms_key_mismatch');
    const blob = Buffer.from(field.ciphertext);
    if (blob.length < HEADER_BYTES + NONCE_BYTES + TAG_BYTES) {
      throw new Error('kms_ciphertext_invalid');
    }
    if (blob[0] !== VERSION) throw new Error('kms_ciphertext_version');
    const wrappedLength = blob.readUInt16BE(1);
    const wrappedStart = HEADER_BYTES;
    const wrappedEnd = wrappedStart + wrappedLength;
    if (blob.length < wrappedEnd + NONCE_BYTES + TAG_BYTES) {
      throw new Error('kms_ciphertext_invalid');
    }
    const wrapped = blob.subarray(wrappedStart, wrappedEnd);
    const nonce = blob.subarray(wrappedEnd, wrappedEnd + NONCE_BYTES);
    const tag = blob.subarray(wrappedEnd + NONCE_BYTES, wrappedEnd + NONCE_BYTES + TAG_BYTES);
    const ciphertext = blob.subarray(wrappedEnd + NONCE_BYTES + TAG_BYTES);
    const decrypted = (await this.client.send(
      new DecryptCommand({
        CiphertextBlob: wrapped,
        EncryptionContext: { purpose: aad },
        KeyId: this.keyId,
      }),
    )) as { Plaintext?: Uint8Array };
    if (decrypted.Plaintext === undefined) throw new Error('kms_decrypt_failed');
    const dataKey = Buffer.from(decrypted.Plaintext);
    try {
      const decipher = createDecipheriv('aes-256-gcm', dataKey, nonce);
      decipher.setAAD(Buffer.from(aad, 'utf8'));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } finally {
      dataKey.fill(0);
    }
  }
}

/**
 * KMS-backed KeyService. No private keys or HMAC keys enter this process:
 * field encryption uses KMS-generated data keys; confidentiality/integrity of
 * the data key uses KMS; JWT signatures are produced by KMS ECDSA_SHA_256.
 * Secrets are only present in memory while a request is served.
 */
export class AwsKmsKeyService implements KeyService {
  readonly signingKeyId: string;
  private jwksCache?: Promise<{ keys: JWK[] }>;
  private readonly fieldCipher: AwsKmsFieldCipher;

  constructor(
    private readonly client: KMSClient | KmsClientLike,
    private readonly config: {
      accountEncryptionKeyId: string;
      hmacKeyId: string;
      signingKeyId: string;
    },
  ) {
    this.signingKeyId = config.signingKeyId;
    this.fieldCipher = new AwsKmsFieldCipher(
      client as KmsClientLike,
      config.accountEncryptionKeyId,
    );
  }

  private async send<T>(command: unknown): Promise<T> {
    return (await (this.client as KmsClientLike).send(command)) as T;
  }

  async encryptField(plaintext: Buffer, aad: string): Promise<EncryptedField> {
    return this.fieldCipher.encryptField(plaintext, aad);
  }

  async decryptField(field: EncryptedField, aad: string): Promise<Buffer> {
    return this.fieldCipher.decryptField(field, aad);
  }

  async hmac(data: Buffer, purpose: string): Promise<Buffer> {
    const result = await this.send<{ Mac?: Uint8Array }>(
      new GenerateMacCommand({
        KeyId: this.config.hmacKeyId,
        MacAlgorithm: 'HMAC_SHA_256',
        Message: Buffer.concat([Buffer.from(purpose, 'utf8'), Buffer.from([0]), data]),
      }),
    );
    if (result.Mac === undefined) throw new Error('kms_hmac_failed');
    return Buffer.from(result.Mac);
  }

  async signJwt(input: JwtSigningInput): Promise<string> {
    const header = {
      ...input.protectedHeader,
      alg: 'ES256',
      kid: this.signingKeyId,
    };
    const encodedHeader = base64url(Buffer.from(JSON.stringify(header), 'utf8'));
    const encodedPayload = base64url(Buffer.from(JSON.stringify(input.payload), 'utf8'));
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signed = await this.send<{ Signature?: Uint8Array }>(
      new SignCommand({
        KeyId: this.config.signingKeyId,
        Message: Buffer.from(signingInput, 'ascii'),
        MessageType: 'RAW',
        SigningAlgorithm: 'ECDSA_SHA_256',
      }),
    );
    if (signed.Signature === undefined) throw new Error('kms_sign_failed');
    const signature = derToP1363(Buffer.from(signed.Signature));
    return `${signingInput}.${base64url(signature)}`;
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    if (this.jwksCache === undefined) {
      this.jwksCache = (async () => {
        const result = await this.send<{ PublicKey?: Uint8Array }>(
          new GetPublicKeyCommand({ KeyId: this.config.signingKeyId }),
        );
        if (result.PublicKey === undefined) throw new Error('kms_public_key_failed');
        const keyObject = createPublicKey({
          key: Buffer.from(result.PublicKey),
          format: 'der',
          type: 'spki',
        });
        const jwk = await exportJWK(keyObject);
        jwk.kid = this.signingKeyId;
        jwk.alg = 'ES256';
        jwk.use = 'sig';
        return { keys: [jwk] };
      })();
    }
    return this.jwksCache;
  }
}

function base64url(value: Buffer): string {
  return value.toString('base64url');
}

/** Convert an ASN.1 DER ECDSA signature to the JWS R||S form (64 bytes). */
export function derToP1363(der: Buffer): Buffer {
  let offset = 0;
  if (der[offset++] !== 0x30) throw new Error('invalid_der_signature');
  let totalLength = readDerLength(der, offset);
  offset = totalLength.next;
  if (totalLength.length !== der.length - offset) {
    throw new Error('invalid_der_signature');
  }
  const parts: Buffer[] = [];
  for (let index = 0; index < 2; index += 1) {
    if (der[offset++] !== 0x02) throw new Error('invalid_der_signature');
    const length = readDerLength(der, offset);
    offset = length.next;
    if (length.length <= 0 || length.length > 33) {
      throw new Error('invalid_der_signature');
    }
    let part = der.subarray(offset, offset + length.length);
    offset += length.length;
    if (part[0] === 0 && part.length > 1) part = part.subarray(1);
    if (part.length > 32) throw new Error('invalid_der_signature');
    const padded = Buffer.alloc(32);
    part.copy(padded, 32 - part.length);
    parts.push(padded);
  }
  if (offset !== der.length) throw new Error('invalid_der_signature');
  return Buffer.concat(parts);
}

function readDerLength(
  der: Buffer,
  offset: number,
): { length: number; next: number } {
  if (offset >= der.length) throw new Error('invalid_der_signature');
  const first = der[offset]!;
  if ((first & 0x80) === 0) {
    return { length: first, next: offset + 1 };
  }
  const bytes = first & 0x7f;
  if (bytes === 0 || bytes > 2 || offset + 1 + bytes > der.length) {
    throw new Error('invalid_der_signature');
  }
  let length = 0;
  for (let index = 0; index < bytes; index += 1) {
    length = (length << 8) | der[offset + 1 + index]!;
  }
  return { length, next: offset + 1 + bytes };
}
