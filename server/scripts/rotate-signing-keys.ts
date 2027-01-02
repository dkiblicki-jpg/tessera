import { generateKeyPairSync } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs';

const jwtPath = process.env.LOCAL_KMS_JWT_PRIVATE_KEY_FILE;
const federationPath = process.env.LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE;
if (jwtPath === undefined || federationPath === undefined) {
  process.stderr.write(
    'LOCAL_KMS_JWT_PRIVATE_KEY_FILE and LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE are required\n',
  );
  process.exit(1);
}

function rotate(path: string, label: string): void {
  if (!existsSync(path)) {
    throw new Error(`${label} key file does not exist: ${path}`);
  }
  const stamp = new Date().toISOString().replace(/[:.]/gu, '-');
  const backup = `${path}.bak-${stamp}`;
  writeFileSync(backup, readFileSync(path), { mode: 0o600 });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const temporary = `${path}.new`;
  writeFileSync(temporary, pem, { mode: 0o600 });
  renameSync(temporary, path);
  chmodSync(path, 0o600);
  process.stdout.write(`${label} signing key rotated; old key kept at ${backup}\n`);
}

try {
  rotate(jwtPath, 'JWT');
  rotate(federationPath, 'federation');
  process.stdout.write(
    'Restart auth/relay after rotation. Old JWTs remain valid until their 2-minute expiry; old federation keys are replaced during the next re-discovery.\n',
  );
} catch (error) {
  process.stderr.write(
    `${error instanceof Error ? error.message : 'signing_key_rotation_failed'}\n`,
  );
  process.exitCode = 1;
}
