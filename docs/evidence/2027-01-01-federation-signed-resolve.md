# Signed federation address resolution — 2027-01-01

Implemented the next federation slice:

- `011_federation_replays.sql`: one-shot federation JTI cache
  (`jti_hash`, expiry).
- `FederationService`:
  - allowlist check for every signed request;
  - signed outbound request JWT (`typ: federation+jwt`, issuer=organization
    domain, audience `tessera-federation`, 60s lifetime, unique JTI, method,
    path, body SHA-256);
  - inbound verification with the peer's discovered JWKS, allowlist, body
    binding, expiry and replay rejection;
  - `resolvePeer(peerDomain, localpart)` calls `POST
    /_federation/v1/resolve`.
- `POST /_federation/v1/resolve`:
  - requires a valid signed request from an allowed peer;
  - returns address, domain, localpart, account id and account status only;
  - unknown address returns 404; invalid/replayed requests return 401.
- `IdentityService.resolveAddress(localpart)`.
- Federation routes are mounted in both AWS-hosted and on-prem auth entrypoints;
  replay cleanup is added to their periodic cleanup.

Validation:

- server suite: **90 passed, 2 skipped (92)**; typecheck passes;
- tests cover peer allowlisting, signed outbound resolve, captured-token
  verification, replay rejection, unknown address and HTTP route behavior.

Open:

- Response is authenticated only by TLS + allowlisted endpoint, not by a
  peer-signed response yet.
- The federation signing key is currently the auth JWT key; a separate
  federation key should be introduced before production.
- No remote prekey/device lookup, envelope forwarding, receipts or remote
  contact UI yet.
- No live two-server test; no open federation.
