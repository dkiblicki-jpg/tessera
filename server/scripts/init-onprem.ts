import {
  chmodSync,
  existsSync,
  mkdirSync,
  writeFileSync,
} from 'node:fs';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { resolve } from 'node:path';

const dir = resolve(process.env.ONPREM_KEY_DIR ?? './data/local-kms');
const masterKeyPath = resolve(dir, 'master.key');
const jwtPrivateKeyPath = resolve(dir, 'jwt-signing.pem');
const federationPrivateKeyPath = resolve(dir, 'federation-signing.pem');

if (
  existsSync(masterKeyPath) ||
  existsSync(jwtPrivateKeyPath) ||
  existsSync(federationPrivateKeyPath)
) {
  process.stderr.write(
    `refusing to overwrite existing local KMS files in ${dir}\n`,
  );
  process.exit(1);
}

mkdirSync(dir, { recursive: true, mode: 0o700 });
writeFileSync(masterKeyPath, randomBytes(32), { mode: 0o600 });
const { privateKey } = generateKeyPairSync('ec', {
  namedCurve: 'P-256',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
writeFileSync(jwtPrivateKeyPath, privateKey, { mode: 0o600 });
const { privateKey: federationPrivateKey } = generateKeyPairSync('ec', {
  namedCurve: 'P-256',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
writeFileSync(federationPrivateKeyPath, federationPrivateKey, { mode: 0o600 });
if (process.platform !== 'win32') {
  chmodSync(dir, 0o700);
  chmodSync(masterKeyPath, 0o600);
  chmodSync(jwtPrivateKeyPath, 0o600);
  chmodSync(federationPrivateKeyPath, 0o600);
}

process.stdout.write(
  [
    `created ${masterKeyPath}`,
    `created ${jwtPrivateKeyPath}`,
    `created ${federationPrivateKeyPath}`,
    '',
    'Back up all files offline. Losing master.key or a signing key loses',
    'access to organization data/session/federation identity. Do not commit them.',
    '',
    'LOCAL_KMS_MASTER_KEY_FILE=' + masterKeyPath,
    'LOCAL_KMS_JWT_PRIVATE_KEY_FILE=' + jwtPrivateKeyPath,
    'LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE=' + federationPrivateKeyPath,
    'LOCAL_KMS_FIELD_KEY_ID=local-field-1',
    'LOCAL_KMS_HMAC_KEY_ID=local-hmac-1',
    'LOCAL_KMS_SIGNING_KEY_ID=local-jwt-1',
    'LOCAL_KMS_FEDERATION_SIGNING_KEY_ID=local-federation-1',
    '',
  ].join('\n'),
);
