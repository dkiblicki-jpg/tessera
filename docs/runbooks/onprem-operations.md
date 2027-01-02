# On-prem operations runbook

This runbook covers the single-node on-prem profile in
[deploy/onprem](../deploy/onprem/README.md). It is a pilot runbook, not a
production SLO/on-call document.

## Health and system status

- Public liveness: `GET https://<SITE_DOMAIN>/healthz` → `{"status":"ok"}`.
- Docker health: `docker compose ps`; auth and relay have healthchecks.
- Admin UI: **System** shows application version, Node.js, uptime, PostgreSQL
  version, applied account migrations, federation peers, JWT/federation key IDs,
  backup availability and the manual update mode.
- There is **no self-update endpoint**. Upgrades are an operator action:
  back up, pull the new source, `docker compose build`, then
  `docker compose up -d`. Migrations run before auth/relay.

## Accounts backup and restore

The admin UI **Backup** page downloads the accounts database (custom-format
`pg_dump` from PostgreSQL 18) and can restore an uploaded dump. The server
image includes the PostgreSQL 18 client for this purpose. The relay database
is deliberately excluded; never back up or restore relay envelopes.

1. Log in as an admin and open **Backup**.
2. Download the accounts dump and store it offline with the KMS files.
3. To restore, download a fresh backup first, then upload the dump with the
   exact confirmation phrase `RESTORE_ACCOUNTS`.
4. Restore is a single transaction. A failed restore does not partially apply.
   Existing admin sessions may need to sign in again.

CLI equivalents from the compose directory:

```sh
./backup-accounts.sh /secure/accounts.dump
./verify-restore.sh /secure/accounts.dump   # restore into a temporary DB
```

Backup does not include KMS files. Losing `master.key` or the signing keys
makes encrypted fields, sessions or federation identity unusable.

## Admin lockout recovery

`admin:create` creates an initial admin. Use `admin:reset` from the host when
the password or TOTP is lost:

```sh
docker compose exec -T \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD='<new long password>' \
  auth node --import tsx scripts/reset-admin.ts
```

The command prints a new TOTP provisioning URI once. Store it offline. Existing
admin sessions are not revoked immediately; remove/recreate the admin or wait
for session expiry if that matters.

A signed-in admin can change the password under **Security**; the change
requires the current password and a current TOTP code and is audited.

## KMS/signing key rotation

`onprem:rotate-signing` rotates the JWT and federation **signing** key files and
keeps timestamped `.bak-*` copies with mode 0600:

```sh
cd server
LOCAL_KMS_JWT_PRIVATE_KEY_FILE=/path/jwt-signing.pem \
LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE=/path/federation-signing.pem \
pnpm onprem:rotate-signing
```

Then restart auth/relay. Old JWTs expire within their 2-minute TTL; remote
peers must re-discover the new federation key (admin **Re-discover keys** or
the `federation:peer rediscover` CLI). Admin federation page fingerprints make
this compareable out of band.

The field/HMAC master key is **not** rotated by this command. Rotating the
master key requires an offline re-encryption of all encrypted account/admin
fields and is not automated in this pilot; plan it as a maintenance migration
with a tested restore path.

## Audit and access control

- Admin login is rate-limited (5 attempts per 15 minutes per IP+username) and
  successful/failed logins are recorded.
- Invite creation, federation changes, backup download/restore, password
  changes and resets are recorded in `audit_events`.
- Admin mutations require the session cookie and CSRF token.
- Admin traffic is HTTPS through Caddy; `/internal/*` is blocked at the public
  edge.

## Restore drill (before relying on backups)

1. Take an accounts backup.
2. Add a marker (for example an invite) after the backup.
3. Restore the backup and confirm the marker is gone and the rest of the
   accounts/admin state is present.
4. Confirm login works with the KMS files and that `System` reports healthy
   database/migrations.

## Known limits

- No automated backup schedule or PITR; only manual download/CLI backup.
- No high-availability/on-call; single-node pilot.
- Field/HMAC master key rotation is manual and not automated.
- Public customer DNS/ACME and a real Linux host still need the external
  deployment check.
