# Own address and federation device identity — 2027-01-01

Added the identity lookup needed for remote sender verification:

- `GET /v1/account/address` (local device auth) returns the account's
  `localpart@domain` address.
- `IdentityService.getOwnAddress` reads the assigned localpart.
- `POST /_federation/v1/identity` (signed federation request):
  - resolves an active remote account/device by localpart + device UUID;
  - returns account/device/routing/signal-device/identity-key binding;
  - does not consume one-time prekeys and does not return phone/name.
- `GET /v1/federation/identity?address=...&device=...` (local device auth):
  - own domain rejected (`local_recipient`);
  - rate-limited (`federation-identity`, 120 / 5 min);
  - calls the allowlisted peer.
- FederationService `resolvePeerDeviceIdentity` signs the outbound request.
- Android core:
  - `OwnAddress` model;
  - `TesseraAuthClient.getOwnAddress`;
  - `TesseraAuthClient.getRemoteDeviceIdentity`.
- Tests cover own address, remote identity lookup, signed inbound identity and
  core client requests.

Validation:

- server suite: **99 passed, 2 skipped (101)**; typecheck passes;
- Android core: **79 passed**; app: **38 passed**.

Still open:

- ChatTransport does not yet include sender address in EnvelopeFrame or use
  remote identity on receive.
- No remote contact storage/UI.
- No receipts forwarding, peer response signing, separate federation key or
  live two-server test.
