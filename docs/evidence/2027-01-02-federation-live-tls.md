# Sprint 3: live TLS two-server federation — 2027-01-02

Two on-prem organization stacks were built and started together under
`deploy/federation-lab` on WSL2 Ubuntu/Docker:

- `a.tessera.test`: auth-a, relay-a, postgres-a;
- `b.tessera.test`: auth-b, relay-b, postgres-b;
- one Caddy instance with two TLS virtual hosts and Docker DNS aliases;
- separate KMS key sets per organization;
- lab CA trusted by both auth containers through `NODE_EXTRA_CA_CERTS`.

All lab services started and became healthy; both migration pairs exited 0.

## Verified over real HTTPS

- Caddy served both domains from the lab CA; host-side curl with `--resolve`
  and container-to-container Node fetch both passed.
- Each server discovered the other through
  `/.well-known/tessera-federation.json`; the admin/CLI allowlist persisted the
  peer key set.
- `federation:resolve` from A to B returned
  `{"address":"bob@b.tessera.test",...}`; reverse resolve returned
  `{"address":"alice@a.tessera.test",...}`. Both requests and responses were
  signed and verified over TLS.
- A per-peer rate limit of 1/min accepted the first resolve and rejected the
  second.
- B blocked A; A->B resolve failed; B allowed A again; resolve succeeded.
- B's federation signing key was rotated. A rejected the old key with
  `federation_response_invalid`; after A re-discovered B's metadata, resolve
  succeeded again.
- Admin UI: TOTP login, federation peer listing with `kid: fingerprint`,
  re-discover, block and allow actions worked through HTTPS; the blocked
  resolve failed and the allowed resolve succeeded.

## Defects found by the live run and fixed

- PostgreSQL `jsonb` was returned by the real `postgres` client as a JSON
  string in `federation_peers.server_keys`; PGlite tests hid this. Peer reads
  now normalize the field. This was a real signature-verification blocker on
  PostgreSQL.
- Internal HTTP host allowlists needed the Compose service-name suffixes used
  by the two-server lab (`auth-a`, `relay-a`, etc.).
- The lab auth service initially lacked `INTERNAL_SERVICE_TOKEN`; the compose
  environment now maps the per-org token.
- Admin federation copy and the new key fingerprint/action UI were exercised
  live.

## Validation counts

- server: **108 passed, 2 skipped (110)**; typecheck passes;
- Android unchanged: **84 core + 38 app**;
- lab services: 2 Postgres, 2 auth, 2 relay, Caddy healthy; four migrations
  exited 0.

## Not verified / external

- Public customer DNS and ACME certificate; the lab uses a self-signed CA and
  `*.tessera.test`.
- Live prekey/envelope delivery on this two-server lab; that path is covered by
  the in-process two-server test, while the lab covers signed discovery,
  resolve, allowlist, rate limit, key rotation and admin actions.
- Separate AWS KMS federation key/IAM provisioning (configuration exists;
  no AWS account was exercised).
- Full Android E2E over the two-server lab.
