# Android federation client methods — 2027-01-01

Added the client-side API surface for the device-facing federation endpoints:

- `TesseraAuthClient.resolveRemotePreKeys(address)`:
  - URL-encodes the `localpart@domain` address;
  - calls `GET /v1/federation/prekeys`;
  - parses remote device UUID/routing id/prekey bundles.
- `TesseraAuthClient.sendRemoteEnvelope(...)`:
  - calls `POST /v1/federation/envelopes`;
  - base64url-encodes ciphertext;
  - validates TTL 60s..7d.
- New models in `FederationModels.kt`:
  - `RemotePreKeyDevice`, `RemotePreKeySet`, `RemoteEnvelopeAck`.
- Tests:
  - remote prekey request path/DPoP/authorization and response parsing;
  - remote envelope request path/body and DPoP/authorization.

Validation:

- Android core tests: **77 passed**, app: **38 passed**;
- `:core:testDebugUnitTest` and `:app:testDebugUnitTest` succeed;
- test base URL now uses `http://localhost:<port>` explicitly because the
  MockWebServer hostname resolution on this machine returned a non-loopback
  local hostname;
- no Android UI or ChatTransport integration yet.

Still open:

- Add remote contact storage/UI.
- Add a remote `PreKeyDirectory`/`EnvelopeTransport` path to `ChatTransport`.
- Verify remote sender identity when receiving federated envelopes; the
  current local receive path expects a local device-directory entry.
- Receipts, peer-signed federation responses, separate federation key and a
  live two-server test remain.
