# Sprint 2: real on-prem Compose stand — 2027-01-02

The single-node `deploy/onprem` stack was built and started on Ubuntu 26.04
(WSL2) with Docker Engine 29.1.3 and Docker Compose 2.40.3. `SITE_DOMAIN` was
`localhost`; Caddy used its internal CA because no customer DNS/ACME
certificate was available.

## Verified

- Docker images built for auth, relay and both migration services.
- PostgreSQL 18 containers healthy; both migration services exited 0.
- Auth and relay became healthy through Compose healthchecks.
- Caddy served HTTPS; HTTP returned 308 to HTTPS.
- `/healthz` returned `{"status":"ok"}` via Caddy.
- Public `/.well-known/tessera-federation.json` returned the server federation
  key.
- `/internal/*` through Caddy returned 404; relay requests without DPoP
  returned 401.
- Admin operator bootstrap via `pnpm admin:create` succeeded.
- Admin TOTP login succeeded; dashboard, invitations, federation and audit
  pages were reachable.
- An invite created through the admin UI was listed.
- Invite API `POST /v1/registration/invite` returned a registration ticket.
- `docker compose restart` preserved accounts, admin session and invites.
- `backup-accounts.sh` produced a custom-format accounts dump;
  `verify-restore.sh` restored it into a temporary database and reported
  24 public tables and 1 admin user.

## Deployment defects found and fixed

- PostgreSQL 18 expects the data volume at `/var/lib/postgresql`, not
  `/var/lib/postgresql/data`.
- Internal HTTP URLs used by Compose (`relay`, `auth`) were rejected by
  HTTPS-only validators in auth (`HttpRelayRevoker`) and relay
  (`HttpDeviceStatusChecker`, `AUTH_JWKS_URL`, `AUTH_DEVICE_STATUS_URL`).
  HTTP is now allowed only for the internal service hostnames.
- Caddy now blocks `/internal/*` so the public edge exposes only the device
  and admin APIs.
- `LOCAL_KMS_HOST_DIR` can point at a host directory with POSIX 600 KMS files
  (WSL NTFS mounts do not preserve restrictive modes).
- Stale admin federation copy was corrected.
- Vitest's 5s default was too tight for some PGlite-heavy tests on this host;
  `vitest.config.ts` sets 15s test / 30s hook timeouts.

## Validation counts

- server: **106 passed, 2 skipped (108)**; typecheck/build pass;
- Android unchanged: **84 core + 38 app**;
- Compose stack: all seven services built/healthy; migration services exited 0.

## Explicitly not verified

- A customer Linux host and public DNS/ACME certificate.
- Live two-server federation over TLS.
- Android app against this stack.
- Hardware-backed Key Attestation on a physical device.
- Automated backup scheduling/PITR; only manual dump/restore scripts exist.
- Admin backup/restore/key-rotation UI (Sprint 4).
