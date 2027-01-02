# Self-hosted pilot deployment (Docker Compose)

This is the **single-node pilot** profile: reverse proxy/TLS, auth, relay,
accounts/relay PostgreSQL, local KMS, invite-only onboarding, Android Key
Attestation, federation v1 allowlist, and the minimal admin UI. It has no push,
no SMS, and no HSM. Do not present it as production-ready.

## Prerequisites

- A Linux host with Docker Engine and Docker Compose v2.
- A public DNS name pointing to the host, for example
  `messenger.example.org`; ports 80/443 reachable (Caddy obtains the
  certificate automatically).
- A backup location for the accounts DB and the local KMS key files.
- The host must be able to reach the internet for the pilot's Android devices.
- Do not expose PostgreSQL ports publicly.

## 0. Android client configuration

The current APK requires the server's HTTPS URL and **two SPKI pins** at
enrollment. Current SPKI pin:

```bash
openssl s_client -servername messenger.example.org \
  -connect messenger.example.org:443 </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

Prefix the result with `sha256/`. A second pin should be prepared for the
backup certificate. **Let's Encrypt/Caddy automatic certificates rotate and
will break pinning unless the client is updated**; for a pinned pilot use a
customer-managed certificate/CA with controlled SPKI rotation, or plan an app
update before renewal. The current server expects pins by design; this is an
open operational compromise.

Release signing certificate fingerprints for Android passkeys/assetlinks:

```bash
keytool -list -v -keystore upload.jks -alias upload
```

Put the SHA-256 fingerprint(s) in `ANDROID_ASSETLINKS_SHA256`; the auth server
derives the `android:apk-key-hash:` origins, serves
`/.well-known/assetlinks.json`, and uses the same fingerprint(s) to validate
the Android Key Attestation signing certificate. The repository pins the Google
attestation roots in
`server/certs/android-key-attestation-roots/google-attestation-roots.json`;
`ANDROID_KEY_ATTESTATION_ROOTS_FILE` defaults to that image path. The auth
server contacts Google's attestation revocation service at registration/login;
an unavailable revocation service fails closed. Hardware-backed attestation is
not available on emulators.

## 1. Prepare keys

On the host (Node 24 + pnpm):

```powershell
cd server
pnpm install --frozen-lockfile
pnpm onprem:init
```

This creates `server/data/local-kms/master.key`, `jwt-signing.pem`, and
`federation-signing.pem` with restrictive permissions. Back all three files up
offline before starting. Losing them loses access to the organization data,
session issuer, or federation identity. The container runs as uid 1000
(`node`); make sure the mounted files are readable by that uid (for example
`chown -R 1000:1000 server/data/local-kms` on Linux).

## 2. Configure

```powershell
cd deploy/onprem
Copy-Item .env.example .env
```

Set at least:

- `SITE_DOMAIN` — public hostname (no scheme);
- `POSTGRES_USER`, `POSTGRES_ACCOUNTS_PASSWORD`, `POSTGRES_RELAY_PASSWORD`
  (use URL-safe characters, because they are embedded in `DATABASE_URL`);
- `INTERNAL_SERVICE_TOKEN` — long random token;
- `AUTH_RP_NAME`, `AUTH_AUDIENCE`;
- `LOCAL_KMS_*` paths (container paths; defaults match the mount).

The auth/relay URLs are assembled by the compose file from `SITE_DOMAIN`.
Do not commit `.env`.

## 3. Start

```powershell
docker compose up -d --build
docker compose ps
```

Migration services (`migrate-accounts`, `migrate-relay`) run once and exit.
Auth and relay are not published directly; Caddy is the only public ingress.

Routes:

- `https://<SITE_DOMAIN>/v1/relay/*` → relay;
- all other `/v1/*`, `/.well-known/jwks.json`, `/healthz` → auth;
- `/admin*` → admin UI on auth.

## 4. Bootstrap administrator

Put an admin password in the shell only for this command; it is not printed:

```powershell
docker compose exec `
  -e ADMIN_USERNAME=admin `
  -e ADMIN_PASSWORD='use-a-long-random-password' `
  auth pnpm admin:create
```

Save the printed `otpauth://` URI in your authenticator. Open
`https://<SITE_DOMAIN>/admin`, sign in with username + password + TOTP, then
create a one-time invite under **Invitations**. Each invite requires a localpart
(admin-assigned, 3-32 lowercase ASCII characters); the future address is
`localpart@<SITE_DOMAIN>`.

The admin UI currently exposes dashboard, invitations, users/devices,
federation peer discovery/allowlist, and audit. Signed address resolution,
remote prekey/device lookup, device-facing federation API and server-to-server
envelope delivery are implemented; Android remote contacts, attachments,
receipts and safety numbers are covered by the two-transport core test. The admin UI also has **System** (version/health/migration/key IDs) and
**Backup** (download/restore accounts DB); key rotation is a host CLI
(`onprem:rotate-signing`) plus restart, not a web control.

## 5. Invite-only registration

The server has no SMS. The current Android client still has an SMS
registration UI; until the invite/runtime enrollment UI lands, redeem an invite
over the API:

```text
POST https://<SITE_DOMAIN>/v1/registration/invite
Content-Type: application/json
{"code":"<invite-code>"}
```

The response is a registration ticket for the existing passkey/TOTP/recovery
flow. Do not put invite codes in logs, chat, or tickets.

## 6. Backups and lifecycle

- **Accounts DB**: back up the `accounts-data` volume/pg_dump and the local KMS
  files; test restore. Losing the KMS files makes accounts fields/sessions
  unreadable. Manual scripts from `deploy/onprem`:
  `./backup-accounts.sh /secure/path/accounts.dump` and
  `./verify-restore.sh /secure/path/accounts.dump` (the latter restores into a
  temporary database and drops it). The admin **Backup** page also downloads
  and restores the accounts DB (single-transaction restore with explicit
  confirmation); see [the operations runbook](../../docs/runbooks/onprem-operations.md).
  No PITR/automated backup schedule is configured yet.
- **Relay DB**: **no backup/PITR/snapshot** by design. Do not configure automatic
  backups on the relay volume/DB. Envelopes are temporary and may be lost.
- **Keys**: offline backup of `master.key`, `jwt-signing.pem` and
  `federation-signing.pem`; never put them in Git or object storage without
  encryption. JWT/federation signing-key rotation uses
  `pnpm onprem:rotate-signing`; restart is required.
- **Admin lockout**: `pnpm admin:reset` from a host shell prints a new TOTP URI;
  signed-in admins can change their password under **Security**.
- **Updates**: back up accounts DB and keys, pull the new source, rebuild, and
  run `docker compose up -d`. Migration services run before auth/relay. There is
  no self-update UI.
- **Logs**: no message content; review logs for plaintext/secret leaks.

## 7. Known pilot limits

- No push (WebSocket/pull only while the client is active);
- no SMS and no phone recovery for invite-created accounts;
- Android Key Attestation requires a real device and network access to Google's
  attestation revocation service; emulators will not produce hardware-backed
  attestation;
- federation is allowlist-only; live two-server TLS and key-rotation validation
  are in [deploy/federation-lab](../federation-lab/README.md), not on a customer
  public DNS/ACME stand;
- no HSM/customer KMS; local key files only;
- admin Backup UI and scripts cover accounts DB only; there is no automated
  schedule/PITR, no web master-key rotation and no self-update control;
- tested on WSL2 Ubuntu/Docker with `SITE_DOMAIN=localhost` and Caddy's
  internal CA; a customer Linux host, public DNS/ACME certificate and live
  customer public DNS/ACME still need an external stand; the TLS federation lab
validates two-server federation with a self-signed CA.

## 8. Local WSL2 verification — 2027-01-02

The single-node profile was started from `deploy/onprem` on Ubuntu 26.04 under
WSL2 with Docker Engine 29.1.3 and Docker Compose 2.40.3. Local verification:

- PostgreSQL 18: two databases, migration services completed;
- Caddy: HTTPS via internal CA, HTTP 308 to HTTPS, `/internal/*` returns 404;
- auth/relay health checks healthy through Compose;
- admin bootstrap created an operator; TOTP login and the invitations page
  worked; an invite created in the admin UI was listed and persisted;
- `POST /v1/registration/invite` redeemed an invite and returned a ticket;
- no-DPoP relay request returned 401; the public federation well-known document
  listed the server federation key;
- `docker compose restart` preserved accounts, admin session and invites;
- `backup-accounts.sh` produced a custom-format dump and `verify-restore.sh`
  restored it into a temporary DB (24 public tables, one admin user).

Fixes found by this run and now committed: PostgreSQL 18 data mount moved to
`/var/lib/postgresql`; internal auth/relay HTTP URLs are allowed only for
Docker service hostnames; Caddy blocks `/internal/*`; KMS host directory is
configurable.

Not verified: a customer Linux host/public DNS/ACME certificate, Android client
against this stack, and hardware-backed Key Attestation on a physical device.
Live two-server federation over TLS is verified separately in
[deploy/federation-lab](../federation-lab/README.md) with a lab CA.
