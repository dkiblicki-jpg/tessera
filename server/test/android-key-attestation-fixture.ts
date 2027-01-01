import 'reflect-metadata';
import { createPrivateKey, webcrypto, type KeyObject } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import {
  AttestationApplicationId,
  AttestationPackageInfo,
  AuthorizationList,
  KeyDescription,
  RootOfTrust,
  SecurityLevel,
  VerifiedBootState,
  id_ce_keyDescription,
} from '@peculiar/asn1-android';

x509.cryptoProvider.set(webcrypto as never);

const ALG = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const DAY = 86_400_000;
let serial = 1;

interface TestKey {
  keys: {
    publicKey: never;
    privateKey: never;
  };
  privateKey: KeyObject;
}

async function newKey(): Promise<TestKey> {
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as TestKey['keys'];
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey));
  return { keys, privateKey: createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }) };
}

async function cert(opts: {
  subject: string;
  issuer: string;
  key: TestKey;
  issuerKey: TestKey;
  ca: boolean;
  extensions?: x509.Extension[];
}): Promise<x509.X509Certificate> {
  return x509.X509CertificateGenerator.create({
    serialNumber: (serial++).toString(16).padStart(2, '0'),
    subject: opts.subject,
    issuer: opts.issuer,
    notBefore: new Date(Date.now() - DAY),
    notAfter: new Date(Date.now() + 365 * DAY),
    signingAlgorithm: SIGN,
    publicKey: opts.key.keys.publicKey,
    signingKey: opts.issuerKey.keys.privateKey,
    extensions: [
      new x509.BasicConstraintsExtension(opts.ca, undefined, true),
      ...(opts.extensions ?? []),
    ],
  });
}

export interface AndroidAttestationFixture {
  rootPem: string;
  chain: string[];
}

export async function createAndroidAttestationFixture(options: {
  challenge: string;
  packageName: string;
  signingDigest: Buffer;
}): Promise<AndroidAttestationFixture> {
  const rootKey = await newKey();
  const rootName = 'CN=Test Root';
  const root = await cert({
    subject: rootName,
    issuer: rootName,
    key: rootKey,
    issuerKey: rootKey,
    ca: true,
  });
  const interKey = await newKey();
  const inter = await cert({
    subject: 'CN=Test Inter',
    issuer: rootName,
    key: interKey,
    issuerKey: rootKey,
    ca: true,
  });
  const appId = new AttestationApplicationId({
    packageInfos: [
      new AttestationPackageInfo({
        packageName: new OctetString(Buffer.from(options.packageName)),
        version: 1,
      }),
    ],
    signatureDigests: [new OctetString(options.signingDigest)],
  });
  const level = SecurityLevel.trustedEnvironment;
  const hw = new AuthorizationList({
    rootOfTrust: new RootOfTrust({
      verifiedBootKey: new OctetString(Buffer.alloc(32, 1)),
      deviceLocked: true,
      verifiedBootState: VerifiedBootState.verified,
      verifiedBootHash: new OctetString(Buffer.alloc(32, 2)),
    }),
    osPatchLevel: 202601,
    noAuthRequired: null,
  });
  const keyDescription = new KeyDescription({
    attestationVersion: 300,
    attestationSecurityLevel: level,
    keymasterVersion: 300,
    keymasterSecurityLevel: level,
    attestationChallenge: new OctetString(Buffer.from(options.challenge, 'utf8')),
    uniqueId: new OctetString(Buffer.alloc(0)),
    softwareEnforced: new AuthorizationList({
      attestationApplicationId: new OctetString(AsnConvert.serialize(appId)),
    }),
    teeEnforced: hw,
  });
  const leafKey = await newKey();
  const leaf = await cert({
    subject: 'CN=Android Keystore Key',
    issuer: 'CN=Test Inter',
    key: leafKey,
    issuerKey: interKey,
    ca: false,
    extensions: [
      new x509.Extension(
        id_ce_keyDescription,
        false,
        AsnConvert.serialize(keyDescription),
      ),
    ],
  });
  return {
    rootPem: root.toString(),
    chain: [
      Buffer.from(leaf.rawData).toString('base64url'),
      Buffer.from(inter.rawData).toString('base64url'),
      Buffer.from(root.rawData).toString('base64url'),
    ],
  };
}
