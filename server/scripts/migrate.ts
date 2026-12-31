import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import postgres from 'postgres';

const databaseUrl = process.env.DATABASE_URL;
if (databaseUrl === undefined || databaseUrl.trim() === '') {
  process.stderr.write('DATABASE_URL is required\n');
  process.exit(1);
}

const migrationSet = process.env.MIGRATIONS_SET;
if (migrationSet !== 'relay' && migrationSet !== 'accounts') {
  process.stderr.write('MIGRATIONS_SET must be relay or accounts\n');
  process.exit(1);
}

const sql = postgres(databaseUrl, { max: 1, onnotice: () => undefined });
const migrationsDir = fileURLToPath(
  new URL(`../migrations/${migrationSet}`, import.meta.url),
);

try {
  await sql.unsafe(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )
  `);

  const files = (await readdir(migrationsDir))
    .filter((name) => /^\d+.*\.sql$/u.test(name))
    .sort();

  for (const name of files) {
    const already = await sql<{ name: string }[]>`
      SELECT name FROM schema_migrations WHERE name = ${name}
    `;
    if (already.length > 0) {
      process.stdout.write(`skip ${name}\n`);
      continue;
    }

    const body = await readFile(`${migrationsDir}/${name}`, 'utf8');
    await sql.begin(async (tx) => {
      await tx.unsafe(body);
      await tx`INSERT INTO schema_migrations (name) VALUES (${name})`;
    });
    process.stdout.write(`applied ${name}\n`);
  }
} catch {
  process.stderr.write('migration failed; inspect database connectivity/schema\n');
  process.exitCode = 1;
} finally {
  await sql.end({ timeout: 5 });
}
