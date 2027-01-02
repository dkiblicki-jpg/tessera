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
  const rows = await sql`
    SELECT id FROM admin_users WHERE username = ${username} AND disabled_at IS NULL
  `;
  const admin = rows[0] as { id: string } | undefined;
  if (admin === undefined) {
    process.stderr.write('admin user not found\n');
    process.exitCode = 1;
  } else {
    const secret = authenticator.generateSecret(32);
    const encrypted = await keys.encryptField(
      Buffer.from(secret, 'utf8'),
      `admin-totp:${admin.id}`,
    );
    const passwordHash = await hashArgon2(password, {
      type: argon2id,
      memoryCost: 19_456,
      timeCost: 2,
      parallelism: 1,
    });
    await sql`
      UPDATE admin_users
         SET password_hash = ${passwordHash},
             totp_secret_enc = ${encrypted.ciphertext},
             totp_secret_key_id = ${encrypted.keyId},
             totp_last_step = NULL,
             disabled_at = NULL
       WHERE id = ${admin.id}
    `;
    await sql`
      INSERT INTO audit_events (event_type, actor_device_id, outcome, metadata)
      VALUES ('admin.password.reset', NULL, 'success', ${JSON.stringify({
        admin_id: admin.id,
        username,
      })}::jsonb)
    `;
    process.stdout.write(
      [
        `reset admin ${username}`,
        authenticator.keyuri(username, 'Tessera', secret),
        'Store the new TOTP secret now; it is not shown again.',
        'Restart is not required; old admin sessions remain until they expire.',
        '',
      ].join('\n'),
    );
  }
} catch {
  process.stderr.write('admin reset failed; inspect database/schema or duplicate username\n');
  process.exitCode = 1;
} finally {
  await sql.end({ timeout: 5 });
}
