import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const MAX_BACKUP_BYTES = 100 * 1024 * 1024;

/**
 * Accounts-DB backup/restore for the on-prem admin UI. It shells out to the
 * PostgreSQL 18 client installed in the server image; it never dumps the relay
 * database, whose envelopes are intentionally disposable.
 */
export class BackupService {
  constructor(private readonly databaseUrl: string) {}

  async dump(): Promise<Buffer> {
    const dir = await mkdtemp(join(tmpdir(), 'tessera-backup-'));
    const path = join(dir, 'accounts.dump');
    try {
      await execFileAsync(
        'pg_dump',
        [
          '--format=custom',
          '--no-owner',
          '--no-privileges',
          '--file',
          path,
          this.databaseUrl,
        ],
        { maxBuffer: 8 * 1024 * 1024 },
      );
      const dump = await readFile(path);
      if (dump.length > MAX_BACKUP_BYTES) {
        throw new Error('backup_too_large');
      }
      return dump;
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  async restore(dump: Buffer): Promise<void> {
    if (dump.length === 0 || dump.length > MAX_BACKUP_BYTES) {
      throw new Error('backup_invalid_size');
    }
    const dir = await mkdtemp(join(tmpdir(), 'tessera-restore-'));
    const path = join(dir, 'accounts.dump');
    try {
      await writeFile(path, dump, { mode: 0o600 });
      await execFileAsync(
        'pg_restore',
        [
          '--clean',
          '--if-exists',
          '--no-owner',
          '--no-privileges',
          '--single-transaction',
          '--dbname',
          this.databaseUrl,
          path,
        ],
        { maxBuffer: 8 * 1024 * 1024 },
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
}
