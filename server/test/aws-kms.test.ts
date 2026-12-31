import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';
import { AwsKmsKeyService, derToP1363 } from '../src/identity/aws-kms.js';

/**
 * Test KMS double. It implements the same commands with real local crypto so
 * the adapter's serialization/flow can be tested without AWS credentials.
 * It is not a production KMS and is never used by the service entrypoint.
 */
class TestKms {
  private readonly master = randomBytes(32);
  private readonly hmacKey = randomBytes(32);
  private readonly keyPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  readonly calls: string[] = [];

  async send(command: unknown): Promise<unknown> {
    const name = (command as { constructor: { name: string } }).constructor.name;
    this.calls.push(name);
    const input = (command as { input: Record<string, unknown> }).input;

    if (name === 'GenerateDataKeyCommand') {
      const dataKey = randomBytes(32);
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', this.master, nonce);
      const ct = Buffer.concat([cipher.update(dataKey), cipher.final()]);
      const tag = cipher.getAuthTag();
      return { Plaintext: dataKey, CiphertextBlob: Buffer.concat([nonce, tag, ct]) };
    }
    if (name === 'DecryptCommand') {
      const blob = Buffer.from(input.CiphertextBlob as Uint8Array);
      const nonce = blob.subarray(0, 12);
      const tag = blob.subarray(12, 28);
      const ct = blob.subarray(28);
      const decipher = createDecipheriv('aes-256-gcm', this.master, nonce);
      decipher.setAuthTag(tag);
      return { Plaintext: Buffer.concat([decipher.update(ct), decipher.final()]) };
    }
    if (name === 'GenerateMacCommand') {
      return {
        Mac: createHmac('sha256', this.hmacKey)
          .update(Buffer.from(input.Message as Uint8Array))
          .digest(),
      };
    }
    if (name === 'SignCommand') {
      return {
        Signature: sign('sha256', Buffer.from(input.Message as Uint8Array), {
          key: this.keyPair.privateKey,
        }),
      };
    }
    if (name === 'GetPublicKeyCommand') {
      return {
        PublicKey: this.keyPair.publicKey.export({
          type: 'spki',
          format: 'der',
        }),
      };
    }
    throw new Error(`unexpected KMS command ${name}`);
  }
}

describe('AwsKmsKeyService', () => {
  it('encrypts/decrypts with AAD, signs JWT, and publishes JWKS', async () => {
    const kms = new TestKms();
    const service = new AwsKmsKeyService(kms, {
      accountEncryptionKeyId: 'arn:aws:kms:test:111:key/enc',
      hmacKeyId: 'arn:aws:kms:test:111:key/hmac',
      signingKeyId: 'arn:aws:kms:test:111:key/sign',
    });

    const field = await service.encryptField(Buffer.from('+14155550100'), 'phone');
    expect(field.ciphertext.includes(Buffer.from('+14155550100'))).toBe(false);
    await expect(service.decryptField(field, 'phone')).resolves.toEqual(
      Buffer.from('+14155550100'),
    );
    await expect(service.decryptField(field, 'other')).rejects.toThrow();

    const mac1 = await service.hmac(Buffer.from('x'), 'phone-v1');
    const mac2 = await service.hmac(Buffer.from('x'), 'phone-v1');
    expect(mac1.equals(mac2)).toBe(true);
    expect(mac1.equals(await service.hmac(Buffer.from('x'), 'other'))).toBe(false);

    const token = await service.signJwt({
      protectedHeader: { typ: 'at+jwt' },
      payload: { sub: 'account', scope: 'session' },
    });
    const expected = await jwtVerify(
      token,
      createLocalJWKSet(await service.jwks()),
      { typ: 'at+jwt' },
    );
    expect(expected.payload.sub).toBe('account');

    const jwks = await service.jwks();
    expect(jwks.keys[0]?.kid).toBe('arn:aws:kms:test:111:key/sign');
    expect(jwks.keys[0]?.alg).toBe('ES256');
  });

  it('converts DER ECDSA signatures to fixed-width JWS form', () => {
    const keyPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const der = sign('sha256', Buffer.from('payload'), {
      key: keyPair.privateKey,
    });
    const raw = derToP1363(der);
    expect(raw.length).toBe(64);
    // Signing is randomized, but the raw encoding must verify the same input.
    const p1363 = Buffer.from(raw);
    expect(
      verify(
        'sha256',
        Buffer.from('payload'),
        { key: keyPair.publicKey, dsaEncoding: 'ieee-p1363' },
        p1363,
      ),
    ).toBe(true);
  });
});
