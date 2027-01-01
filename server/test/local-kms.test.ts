import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';
import { LocalKmsKeyService } from '../src/identity/local-kms.js';

function makeService(): LocalKmsKeyService {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  return new LocalKmsKeyService({
    masterKey: randomBytes(32),
    fieldKeyId: 'local-field-1',
    hmacKeyId: 'local-hmac-1',
    signingKeyId: 'local-jwt-1',
    jwtPrivateKey: privateKey,
    jwtPublicKey: publicKey,
  });
}

describe('LocalKmsKeyService', () => {
  it('encrypts/decrypts fields with AAD and rejects wrong key/AAD', async () => {
    const service = makeService();
    const plaintext = Buffer.from('organization-local-secret', 'utf8');
    const encrypted = await service.encryptField(plaintext, 'phone');
    expect(encrypted.keyId).toBe('local-field-1');
    expect(encrypted.ciphertext.equals(plaintext)).toBe(false);
    await expect(service.decryptField(encrypted, 'phone')).resolves.toEqual(
      plaintext,
    );
    await expect(service.decryptField(encrypted, 'other')).rejects.toThrow();
    await expect(
      service.decryptField({ ...encrypted, keyId: 'other' }, 'phone'),
    ).rejects.toThrow('local_kms_key_mismatch');

    const other = makeService();
    await expect(other.decryptField(encrypted, 'phone')).rejects.toThrow();
  });

  it('derives purpose-bound HMAC and signs verifiable ES256 JWTs', async () => {
    const service = makeService();
    const data = Buffer.from('payload');
    const mac = await service.hmac(data, 'device-name');
    expect(mac).toHaveLength(32);
    expect(mac.equals(await service.hmac(data, 'device-name'))).toBe(true);
    expect(mac.equals(await service.hmac(data, 'other-purpose'))).toBe(false);

    const token = await service.signJwt({
      protectedHeader: { typ: 'at+jwt' },
      payload: { sub: 'account-1', scope: 'session' },
    });
    const verified = await jwtVerify(
      token,
      createLocalJWKSet(await service.jwks()),
      { algorithms: ['ES256'] },
    );
    expect(verified.payload.sub).toBe('account-1');
    expect(verified.protectedHeader.kid).toBe('local-jwt-1');
    const jwks = await service.jwks();
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]?.alg).toBe('ES256');
  });

  it('refuses weak master-key material and missing key ids', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    expect(
      () =>
        new LocalKmsKeyService({
          masterKey: Buffer.alloc(31),
          fieldKeyId: 'field',
          hmacKeyId: 'hmac',
          signingKeyId: 'jwt',
          jwtPrivateKey: privateKey,
          jwtPublicKey: publicKey,
        }),
    ).toThrow('local_kms_master_key_must_be_32_bytes');
    expect(
      () =>
        new LocalKmsKeyService({
          masterKey: randomBytes(32),
          fieldKeyId: '',
          hmacKeyId: 'hmac',
          signingKeyId: 'jwt',
          jwtPrivateKey: privateKey,
          jwtPublicKey: publicKey,
        }),
    ).toThrow('local_kms_key_ids_required');
  });
});
