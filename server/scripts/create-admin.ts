import { randomUUID } from 'node:crypto';
import { hash as hashArgon2, argon2id } from 'argon2';
import { authenticator } from 'otplib';
import postgres from 'postgres';
import { loadLocalKmsFromFiles } from '../src/identity/local-kms-file.js';

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.trim() === '') {
    throw new Error(`missing required environment variable: ${name}`);
  }
  return value;
}

const databaseUrl = required('DATABASE_URL');
const username = required('ADMIN_USERNAME').trim();
const password = required('ADMIN_PASSWORD');
if (!/^[A-Za-z0-9._-]{3,64}$/u.test(username)) {
  throw new Error('ADMIN_USERNAME must be 3-64 characters [A-Za-z0-9._-]');
}
if (password.length < 12) {
  throw new Error('ADMIN_PASSWORD must be at least 12 characters');
}

const keys = loadLocalKmsFromFiles({
  masterKeyPath: required('LOCAL_KMS_MASTER_KEY_FILE'),
  jwtPrivateKeyPath: required('LOCAL_KMS_JWT_PRIVATE_KEY_FILE'),
  fieldKeyId: required('LOCAL_KMS_FIELD_KEY_ID'),
  hmacKeyId: required('LOCAL_KMS_HMAC_KEY_ID'),
  signingKeyId: required('LOCAL_KMS_SIGNING_KEY_ID'),
});
const sql = postgres(databaseUrl, { max: 1, onnotice: () => undefined });

try {
  const id = randomUUID();
  const secret = authenticator.generateSecret(32);
  const encrypted = await keys.encryptField(
    Buffer.from(secret, 'utf8'),
    `admin-totp:${id}`,
  );
  const passwordHash = await hashArgon2(password, {
    type: argon2id,
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
  });
  await sql`
    INSERT INTO admin_users
      (id, username, password_hash, totp_secret_enc, totp_secret_key_id)
    VALUES
      (${id}, ${username}, ${passwordHash}, ${encrypted.ciphertext}, ${encrypted.keyId})
  `;
  process.stdout.write(
    [
      `created admin ${username}`,
      authenticator.keyuri(username, 'Tessera', secret),
      'Store the TOTP secret now; it is not shown again.',
      'The password was supplied via ADMIN_PASSWORD and is not printed.',
      '',
    ].join('\n'),
  );
} catch {
  process.stderr.write('admin creation failed; inspect database/schema or duplicate username\n');
  process.exitCode = 1;
} finally {
  await sql.end({ timeout: 5 });
}
