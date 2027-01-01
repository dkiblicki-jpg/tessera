import {
  createPrivateKey,
  createPublicKey,
  type KeyObject,
} from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { LocalKmsKeyService } from './local-kms.js';

export interface LocalKmsFileConfig {
  readonly masterKeyPath: string;
  readonly jwtPrivateKeyPath: string;
  readonly fieldKeyId: string;
  readonly hmacKeyId: string;
  readonly signingKeyId: string;
}

function assertPrivateFile(path: string): void {
  if (process.platform === 'win32') return;
  const mode = statSync(path).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(`local_kms_file_permissions_too_open:${path}`);
  }
}

export function loadLocalKmsFromFiles(
  config: LocalKmsFileConfig,
): LocalKmsKeyService {
  assertPrivateFile(config.masterKeyPath);
  assertPrivateFile(config.jwtPrivateKeyPath);
  const masterKey = readFileSync(config.masterKeyPath);
  if (masterKey.length !== 32) {
    throw new Error('local_kms_master_key_must_be_32_bytes');
  }
  const privateKey: KeyObject = createPrivateKey(
    readFileSync(config.jwtPrivateKeyPath, 'utf8'),
  );
  if (
    privateKey.asymmetricKeyType !== 'ec' ||
    privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
  ) {
    throw new Error('local_kms_jwt_key_must_be_p256');
  }
  const publicKey: KeyObject = createPublicKey(privateKey);
  return new LocalKmsKeyService({
    masterKey,
    fieldKeyId: config.fieldKeyId,
    hmacKeyId: config.hmacKeyId,
    signingKeyId: config.signingKeyId,
    jwtPrivateKey: privateKey,
    jwtPublicKey: publicKey,
  });
}
