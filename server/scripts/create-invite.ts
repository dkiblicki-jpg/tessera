import { randomBytes, randomUUID } from 'node:crypto';
import postgres from 'postgres';
import { sha256 } from '../src/identity/util.js';

const databaseUrl = process.env.DATABASE_URL;
if (databaseUrl === undefined || databaseUrl.trim() === '') {
  process.stderr.write('DATABASE_URL is required\n');
  process.exit(1);
}

const ttlHours = Number(process.env.INVITE_TTL_HOURS ?? '24');
if (!Number.isInteger(ttlHours) || ttlHours < 1 || ttlHours > 168) {
  process.stderr.write('INVITE_TTL_HOURS must be an integer from 1 to 168\n');
  process.exit(1);
}

const code = randomBytes(24).toString('base64url');
const expiresAt = new Date(Date.now() + ttlHours * 60 * 60 * 1000);
const sql = postgres(databaseUrl, { max: 1, onnotice: () => undefined });

try {
  await sql`
    INSERT INTO registration_invites (id, code_hash, expires_at)
    VALUES (${randomUUID()}, ${sha256(code)}, ${expiresAt})
  `;
  process.stdout.write(
    `${JSON.stringify({ invite_code: code, expires_at: expiresAt.toISOString() })}\n`,
  );
} catch {
  process.stderr.write('invite creation failed; inspect database connectivity/schema\n');
  process.exitCode = 1;
} finally {
  await sql.end({ timeout: 5 });
}
