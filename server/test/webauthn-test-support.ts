import { createHash, createPrivateKey, randomBytes, sign } from 'node:crypto';
import { createLocalJWKSet, exportJWK, generateKeyPair, importJWK } from 'jose';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { isoCBOR } from '@simplewebauthn/server/helpers';

type KeyLike = Awaited<ReturnType<typeof importJWK>>;

function b64u(value: Buffer | Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

/**
 * Minimal software authenticator used only in tests. It generates real P-256
 * keys and real WebAuthn attestation/assertion structures; it is not a mock
 * of the cryptographic verification path.
 */
export class SoftwareAuthenticator {
  private constructor(
    readonly credentialId: Buffer,
    private readonly privateKey: ReturnType<typeof createPrivateKey>,
    private readonly x: Buffer,
    private readonly y: Buffer,
    private readonly rpId: string,
    private readonly origin: string,
    private readonly userHandle: Buffer,
    private counter = 0,
  ) {}

  static async create(options: {
    rpId: string;
    origin: string;
    userHandle: string;
    credentialId?: Buffer;
  }): Promise<SoftwareAuthenticator> {
    const keyPair = await generateKeyPair('ES256', { extractable: true });
    const jwk = await exportJWK(keyPair.privateKey);
    const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
    const publicJwk = await exportJWK(keyPair.publicKey);
    return new SoftwareAuthenticator(
      options.credentialId ?? randomBytes(32),
      privateKey,
      Buffer.from(publicJwk.x ?? '', 'base64url'),
      Buffer.from(publicJwk.y ?? '', 'base64url'),
      options.rpId,
      options.origin,
      Buffer.from(options.userHandle, 'utf8'),
    );
  }

  get id(): string {
    return b64u(this.credentialId);
  }

  registration(challenge: string): RegistrationResponseJSON {
    const clientData = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge,
        origin: this.origin,
        crossOrigin: false,
      }),
      'utf8',
    );
    const coseKey = isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, this.x],
        [-3, this.y],
      ]),
    );
    const authData = Buffer.concat([
      createHash('sha256').update(this.rpId).digest(),
      Buffer.from([0x45]), // UP + UV + AT
      Buffer.from([0, 0, 0, 0]),
      Buffer.alloc(16),
      Buffer.from([(this.credentialId.length >> 8) & 0xff, this.credentialId.length & 0xff]),
      this.credentialId,
      Buffer.from(coseKey),
    ]);
    const attestationObject = Buffer.from(
      isoCBOR.encode(
        new Map<string | number, any>([
          ['fmt', 'none'],
          ['attStmt', new Map()],
          ['authData', authData],
        ]),
      ),
    );
    return {
      id: this.id,
      rawId: this.id,
      response: {
        clientDataJSON: b64u(clientData),
        attestationObject: b64u(attestationObject),
        authenticatorData: b64u(authData),
        transports: ['internal'],
        publicKeyAlgorithm: -7,
        publicKey: b64u(coseKey),
      },
      clientExtensionResults: {},
      type: 'public-key',
    };
  }

  assertion(challenge: string, counterIncrement = 1): AuthenticationResponseJSON {
    this.counter += counterIncrement;
    const clientData = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge,
        origin: this.origin,
        crossOrigin: false,
      }),
      'utf8',
    );
    const authData = Buffer.concat([
      createHash('sha256').update(this.rpId).digest(),
      Buffer.from([0x05]), // UP + UV
      (() => {
        const buffer = Buffer.alloc(4);
        buffer.writeUInt32BE(this.counter);
        return buffer;
      })(),
    ]);
    const clientDataHash = createHash('sha256').update(clientData).digest();
    const signature = sign('sha256', Buffer.concat([authData, clientDataHash]), {
      key: this.privateKey,
    });
    return {
      id: this.id,
      rawId: this.id,
      response: {
        clientDataJSON: b64u(clientData),
        authenticatorData: b64u(authData),
        signature: b64u(signature),
        userHandle: b64u(this.userHandle),
      },
      clientExtensionResults: {},
      type: 'public-key',
    };
  }
}

export { createLocalJWKSet };
