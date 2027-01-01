# On-prem single-node Docker Compose packaging — 2027-01-01

Added:

- `server/Dockerfile` (Node 24, pnpm 9.15.4, build of `src`, runtime uses
  `dist/onprem-auth-main.js` / `dist/main.js`, non-root `node` user).
- `server/.dockerignore`.
- `deploy/onprem/docker-compose.yml`:
  - separate PostgreSQL accounts/relay services;
  - one-shot migration services per DB;
  - auth (on-prem entrypoint) and relay (no push wake);
  - Caddy reverse proxy for `https://$SITE_DOMAIN`; `/v1/relay*` → relay, rest →
    auth; admin UI at `/admin`;
  - healthchecks and service dependencies.
- `deploy/onprem/Caddyfile`.
- `deploy/onprem/.env.example`.
- `deploy/onprem/README.md` with key generation, startup, admin bootstrap,
  invite redemption, backup/lifecycle and known limits.

State:

- **Not run-tested**: Docker is not installed in the current Windows
  development environment. YAML parses; `docker compose config` / image build /
  `docker compose up` were not observed.
- The deck still has no push, SMS, device attestation, federation, HSM,
  backup/restore automation, or federation/backup/key-rotation admin screens.
- Admin UI and API remain tested only in-process with PGlite and local HTTP
  injection.
- A Linux host run is required before calling this a runnable pilot.
