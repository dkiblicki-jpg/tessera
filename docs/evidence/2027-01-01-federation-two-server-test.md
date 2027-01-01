# Two-server federation integration test — 2027-01-01

Added an in-process two-server test with two independent account databases and
independent server keys:

- server A (`a.test`) and server B (`b.test`) publish their own well-known
  federation metadata and allowlist each other;
- an authenticated device on A requests remote prekeys for `bob@b.test`; the
  request crosses A's signed federation path and returns B's active device
  bundle;
- an authenticated device on A submits a remote envelope; A signs the
  federation request, B validates the signature/issuer/allowlist/body hash and
  active recipient routing id, then enforces relay enqueue via a stub.
- The bridge maps HTTPS hostnames to the in-process Fastify apps with
  `app.inject`; no external network or live PostgreSQL is used.

Validation:

- server suite: **100 passed, 2 skipped (102)**; typecheck passes.

Still open:

- No live networked two-server test with real TLS/customer domains.
- No peer-signed federation responses yet; response integrity is still
  TLS+allowlist.
- Federation signing key is still the auth JWT key.
- No Android two-server E2E; no receipts forwarding; no Android Key Attestation.
