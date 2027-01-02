import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { hash as hashArgon2, verify as verifyArgon2, argon2id } from 'argon2';
import type { Sql } from '../sql.js';
import type { KeyService } from '../identity/kms.js';
import type { IdentityService } from '../identity/service.js';
import { sha256 } from '../identity/util.js';
import { verifyTotp } from '../identity/totp.js';
import type { FederationService, FederationPeer } from '../federation/service.js';

export interface AdminSessionContext {
  readonly sessionId: string;
  readonly adminId: string;
  readonly username: string;
  readonly csrfToken: string;
}

interface AdminRow extends Record<string, unknown> {
  id: string;
  username: string;
  password_hash: string;
  totp_secret_enc: Uint8Array;
  totp_secret_key_id: string;
  totp_last_step: string | number | null;
}

export class AdminService {
  private readonly now: () => Date;

  constructor(
    private readonly deps: {
      sql: Sql;
      keys: KeyService;
      identity: IdentityService;
      federation?: FederationService;
      isBackupAvailable?: boolean;
      federationSigningKeyId?: string;
      now?: () => Date;
    },
  ) {
    this.now = deps.now ?? (() => new Date());
  }

  async authenticate(
    username: string,
    password: string,
    totpCode: string,
  ): Promise<{ sessionToken: string; csrfToken: string; expiresAt: Date }> {
    const now = this.now();
    const rows = await this.deps.sql.query<AdminRow>(
      `SELECT id, username, password_hash, totp_secret_enc,
              totp_secret_key_id, totp_last_step
         FROM admin_users
        WHERE username = $1 AND disabled_at IS NULL`,
      [username],
    );
    const row = rows.rows[0];
    if (row === undefined) throw new Error('invalid_admin_credentials');
    if (!(await verifyArgon2(row.password_hash, password))) {
      throw new Error('invalid_admin_credentials');
    }
    let secret: Buffer;
    try {
      secret = await this.deps.keys.decryptField(
        {
          ciphertext: Buffer.from(row.totp_secret_enc),
          keyId: row.totp_secret_key_id,
        },
        `admin-totp:${row.id}`,
      );
    } catch {
      throw new Error('invalid_admin_credentials');
    }
    const lastStep =
      row.totp_last_step === null ? null : Number(row.totp_last_step);
    const totp = verifyTotp(
      totpCode,
      secret.toString('utf8'),
      now,
      Number.isFinite(lastStep) ? lastStep : null,
    );
    if (!totp.valid || totp.matchedStep === undefined) {
      throw new Error('invalid_admin_credentials');
    }
    await this.deps.sql.query(
      `UPDATE admin_users SET totp_last_step = $1 WHERE id = $2`,
      [totp.matchedStep, row.id],
    );

    const sessionToken = randomBytes(32).toString('base64url');
    const csrfToken = randomBytes(24).toString('base64url');
    const expiresAt = new Date(now.getTime() + 12 * 60 * 60 * 1000);
    await this.deps.sql.query(
      `INSERT INTO admin_sessions
         (id, admin_id, session_hash, csrf_token, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        randomUUID(),
        row.id,
        sha256(sessionToken),
        csrfToken,
        expiresAt,
        now,
      ],
    );
    await this.audit('admin.login', 'success', { admin_id: row.id });
    return { sessionToken, csrfToken, expiresAt };
  }

  async getSession(
    sessionToken: string,
  ): Promise<AdminSessionContext | undefined> {
    const now = this.now();
    const rows = await this.deps.sql.query<{
      id: string;
      admin_id: string;
      username: string;
      csrf_token: string;
    }>(
      `SELECT s.id, s.admin_id, s.csrf_token, u.username
         FROM admin_sessions s
         JOIN admin_users u ON u.id = s.admin_id
        WHERE s.session_hash = $1
          AND s.revoked_at IS NULL
          AND s.expires_at > $2
          AND u.disabled_at IS NULL`,
      [sha256(sessionToken), now],
    );
    const row = rows.rows[0];
    if (row === undefined) return undefined;
    await this.deps.sql.query(
      `UPDATE admin_sessions SET last_seen_at = $1 WHERE id = $2`,
      [now, row.id],
    );
    return {
      sessionId: row.id,
      adminId: row.admin_id,
      username: row.username,
      csrfToken: row.csrf_token,
    };
  }

  async logout(sessionToken: string): Promise<void> {
    await this.deps.sql.query(
      `UPDATE admin_sessions
          SET revoked_at = $1
        WHERE session_hash = $2 AND revoked_at IS NULL`,
      [this.now(), sha256(sessionToken)],
    );
  }

  async createInvite(
    localpart: string,
  ): Promise<{ code: string; expires_at: string; localpart: string }> {
    const invite = await this.deps.identity.createInvite(localpart, this.now());
    await this.audit('admin.invite.created', 'success', {
      localpart: invite.localpart,
    });
    return invite;
  }

  async listInvites(): Promise<
    Array<{
      id: string;
      localpart: string | null;
      expires_at: Date | string;
      consumed_at: Date | string | null;
      created_at: Date | string;
    }>
  > {
    const rows = await this.deps.sql.query<{
      id: string;
      localpart: string | null;
      expires_at: Date | string;
      consumed_at: Date | string | null;
      created_at: Date | string;
    }>(
      `SELECT id, localpart, expires_at, consumed_at, created_at
         FROM registration_invites
        ORDER BY created_at DESC
        LIMIT 50`,
    );
    return rows.rows;
  }

  async listUsers(): Promise<
    Array<{
      id: string;
      status: string;
      created_at: Date | string;
      device_count: string | number;
    }>
  > {
    const rows = await this.deps.sql.query<{
      id: string;
      status: string;
      created_at: Date | string;
      device_count: string | number;
    }>(
      `SELECT a.id, a.status, a.created_at,
              (SELECT count(*) FROM devices d WHERE d.account_id = a.id) AS device_count
         FROM accounts a
        ORDER BY a.created_at DESC
        LIMIT 200`,
    );
    return rows.rows;
  }

  async listDevices(): Promise<
    Array<{
      id: string;
      account_id: string;
      platform: string;
      status: string;
      created_at: Date | string;
    }>
  > {
    const rows = await this.deps.sql.query<{
      id: string;
      account_id: string;
      platform: string;
      status: string;
      created_at: Date | string;
    }>(
      `SELECT id, account_id, platform, status, created_at
         FROM devices
        ORDER BY created_at DESC
        LIMIT 200`,
    );
    return rows.rows;
  }

  async listFederationPeers(): Promise<FederationPeer[]> {
    if (this.deps.federation === undefined) return [];
    return this.deps.federation.listPeers();
  }

  async addFederationPeer(domain: string): Promise<FederationPeer> {
    if (this.deps.federation === undefined) {
      throw new Error('federation_unavailable');
    }
    const peer = await this.deps.federation.addPeer(domain);
    await this.audit('admin.federation.peer.added', 'success', { domain: peer.domain });
    return peer;
  }

  async removeFederationPeer(domain: string): Promise<void> {
    if (this.deps.federation === undefined) {
      throw new Error('federation_unavailable');
    }
    await this.deps.federation.removePeer(domain);
    await this.audit('admin.federation.peer.removed', 'success', { domain });
  }

  async rediscoverFederationPeer(domain: string): Promise<FederationPeer> {
    if (this.deps.federation === undefined) {
      throw new Error('federation_unavailable');
    }
    const peer = await this.deps.federation.rediscoverPeer(domain);
    await this.audit('admin.federation.peer.rediscovered', 'success', {
      domain: peer.domain,
      key_ids: peer.server_keys.keys
        .map((key) => (typeof key.kid === 'string' ? key.kid : '?'))
        .join(','),
    });
    return peer;
  }

  async setFederationPeerAllowed(
    domain: string,
    allowed: boolean,
  ): Promise<FederationPeer> {
    if (this.deps.federation === undefined) {
      throw new Error('federation_unavailable');
    }
    const peer = await this.deps.federation.setPeerAllowed(domain, allowed);
    await this.audit(
      allowed
        ? 'admin.federation.peer.allowed'
        : 'admin.federation.peer.blocked',
      'success',
      { domain: peer.domain },
    );
    return peer;
  }

  async changePassword(
    adminId: string,
    currentPassword: string,
    totpCode: string,
    newPassword: string,
  ): Promise<void> {
    if (newPassword.length < 12) throw new Error('admin_password_too_short');
    const rows = await this.deps.sql.query<{
      id: string;
      password_hash: string;
      totp_secret_enc: Uint8Array;
      totp_secret_key_id: string;
      totp_last_step: string | number | null;
    }>(
      `SELECT id, password_hash, totp_secret_enc, totp_secret_key_id, totp_last_step
         FROM admin_users
        WHERE id = $1 AND disabled_at IS NULL`,
      [adminId],
    );
    const row = rows.rows[0];
    if (row === undefined) throw new Error('invalid_admin_credentials');
    if (!(await verifyArgon2(row.password_hash, currentPassword))) {
      throw new Error('invalid_admin_credentials');
    }
    const secret = await this.deps.keys.decryptField(
      { ciphertext: Buffer.from(row.totp_secret_enc), keyId: row.totp_secret_key_id },
      `admin-totp:${row.id}`,
    );
    const lastStep = row.totp_last_step === null ? null : Number(row.totp_last_step);
    const totp = verifyTotp(
      totpCode,
      secret.toString('utf8'),
      this.now(),
      Number.isFinite(lastStep) ? lastStep : null,
    );
    if (!totp.valid || totp.matchedStep === undefined) {
      throw new Error('invalid_admin_credentials');
    }
    const passwordHash = await hashArgon2(newPassword, {
      type: argon2id,
      memoryCost: 19_456,
      timeCost: 2,
      parallelism: 1,
    });
    await this.deps.sql.query(
      `UPDATE admin_users
          SET password_hash = $2, totp_last_step = $3
        WHERE id = $1`,
      [adminId, passwordHash, totp.matchedStep],
    );
    await this.audit('admin.password.changed', 'success', { admin_id: adminId });
  }

  async recordOperation(
    eventType: string,
    metadata: Record<string, unknown>,
    outcome = 'success',
  ): Promise<void> {
    await this.audit(eventType, outcome, metadata);
  }

  async systemInfo(): Promise<{
    version: string;
    nodeVersion: string;
    uptimeSeconds: number;
    databaseVersion: string;
    migrationCount: number;
    federationPeers: number;
    signingKeyId: string;
    federationSigningKeyId: string;
    backupAvailable: boolean;
    updateMode: string;
  }> {
    let version = 'unknown';
    try {
      const pkg = JSON.parse(
        readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
      ) as { version?: unknown };
      if (typeof pkg.version === 'string') version = pkg.version;
    } catch {
      // The running image always has package.json; keep the page useful if not.
    }
    const db = await this.deps.sql.query<{ version: string }>(
      `SELECT current_setting('server_version') AS version`,
    );
    const migrations = await this.deps.sql.query<{ count: string | number }>(
      `SELECT count(*) AS count FROM schema_migrations`,
    );
    const peers = await this.deps.sql.query<{ count: string | number }>(
      `SELECT count(*) AS count FROM federation_peers`,
    );
    return {
      version,
      nodeVersion: process.version,
      uptimeSeconds: Math.floor(process.uptime()),
      databaseVersion: db.rows[0]?.version ?? 'unknown',
      migrationCount: Number(migrations.rows[0]?.count ?? 0),
      federationPeers: Number(peers.rows[0]?.count ?? 0),
      signingKeyId: this.deps.keys.signingKeyId,
      federationSigningKeyId: this.deps.federationSigningKeyId ?? 'unknown',
      backupAvailable: this.deps.isBackupAvailable === true,
      updateMode: 'manual-host-deploy',
    };
  }

  async listAudit(): Promise<
    Array<{
      occurred_at: Date | string;
      event_type: string;
      outcome: string;
    }>
  > {
    const rows = await this.deps.sql.query<{
      occurred_at: Date | string;
      event_type: string;
      outcome: string;
    }>(
      `SELECT occurred_at, event_type, outcome
         FROM audit_events
        ORDER BY occurred_at DESC
        LIMIT 100`,
    );
    return rows.rows;
  }

  private async audit(
    eventType: string,
    outcome: string,
    metadata: Record<string, unknown>,
  ): Promise<void> {
    await this.deps.sql.query(
      `INSERT INTO audit_events (event_type, actor_device_id, outcome, metadata)
       VALUES ($1, NULL, $2, $3::jsonb)`,
      [eventType, outcome, JSON.stringify(metadata)],
    );
  }
}
