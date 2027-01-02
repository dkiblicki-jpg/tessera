# Sprint 4: admin and operations — 2027-01-02

Implemented and exercised on the WSL2 on-prem Compose stand.

## Admin UI

- **System** page: application version, Node.js, uptime, PostgreSQL version,
  applied account migrations, federation peer count, JWT/federation signing key
  IDs, backup availability and explicit `manual-host-deploy` update mode.
- **Backup** page: accounts-DB download/restore only; relay DB is excluded.
- **Security** page: signed-in admin password change with current password +
  TOTP.
- Admin lockout recovery: `pnpm admin:reset` prints a new TOTP URI once.
- Failed admin logins are now written to the audit log.
- Admin nav now includes System, Backup and Security; all mutations remain
  session + CSRF protected.

## Backup/restore

- Server image now installs PostgreSQL 18 client (`pg_dump` 18.7 verified).
- `BackupService` shells out to `pg_dump -Fc` and
  `pg_restore --clean --if-exists --single-transaction`; upload limit is
  100 MiB.
- Admin restore requires the exact phrase `RESTORE_ACCOUNTS`.
- Live verification: admin backup download was 47,810 bytes; restoring that
  dump returned **Accounts restored**; the audit page then showed
  `admin.backup.restored`.
- CLI scripts `backup-accounts.sh` / `verify-restore.sh` remain available.

## Admin recovery and security

- `admin:reset` changed the local admin password and rotated the TOTP secret.
- A bad password/TOTP login returned 401 and produced
  `admin.login.failed` with outcome `failure`.
- The new Security page changed the admin password with the current TOTP code
  and logged `admin.password.changed`.

## KMS/signing rotation

- `pnpm onprem:rotate-signing` was exercised against a temporary copy of KMS
  files: both JWT and federation signing keys were replaced atomically, old
  keys remained as mode-0600 `.bak-*` files, and the command printed the
  restart/re-discovery instructions.
- The script does not rotate the field/HMAC master key; that needs offline
  re-encryption and is documented as a remaining maintenance migration.

## Runbook

Added [onprem-operations.md](../runbooks/onprem-operations.md) covering health,
backup/restore, admin lockout, signing-key rotation, audit, restore drill and
known limits.

## Validation

- server: **108 passed, 2 skipped (110)**; typecheck/build pass;
- Android unchanged: **84 core + 38 app**;
- on-prem Compose services healthy; admin backup download/restore and image
  build with PostgreSQL 18 client verified.

## Limits

- No automated backup schedule/PITR; only manual/admin download.
- Field/HMAC master-key rotation is not automated.
- No self-update endpoint; host operator deploys with Docker Compose.
- Customer Linux host/public DNS/ACME and hardware Android attestation remain
  external gates.
