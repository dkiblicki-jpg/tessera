# Device-facing federation API — 2027-01-01

Added the local APIs that let an authenticated device use federation:

- `GET /v1/federation/prekeys?address=localpart@peer-domain`
  - requires a local device DPoP/access token;
  - parses/validates the address;
  - rejects own-organization addresses (`local_recipient`);
  - rate-limits per device (`federation-prekey`, 60 / 5 min);
  - calls `FederationService.resolvePeerPreKeys`.
- `POST /v1/federation/envelopes`
  - requires a local device DPoP/access token;
  - validates address, envelope UUID, routing id, ciphertext size and TTL;
  - rate-limits per device (`federation-send`, 60 / min);
  - rejects local recipients (use the local relay path);
  - calls `FederationService.submitEnvelope`.
- `FederationService` is passed into both auth entrypoints; auth app routes
  return `not_found` if federation is absent.
- Added `IdentityService.consumeFederationRate` for the device-scoped rate
  limits.
- Address parsing is centralized in `parseFederatedAddress`.

Validation:

- server suite: **96 passed, 2 skipped (98)**; typecheck passes;
- tests cover authenticated local prekey lookup, authenticated remote envelope
  submission and the existing federation HTTP routes;
- DPoP `htu` remains query-free as required by RFC 9449.

Still open:

- Android has no remote-contact model/UI and no client calls to these APIs yet.
- No receipts forwarding.
- Responses are not peer-signed yet; federation signing key still shares auth
  JWT key.
- No live two-server delivery test.
