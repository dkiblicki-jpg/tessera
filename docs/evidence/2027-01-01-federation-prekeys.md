# Remote prekey/device lookup — 2027-01-01

Implemented the next federation slice after signed address resolution:

- `IdentityService.preKeyBundleForDevice` extracted from the local device
  lookup, preserving atomic one-time-prekey consumption.
- `IdentityService.resolvePreKeyBundles(localpart)`:
  - resolves an active account by localpart;
  - returns all active devices with route id and libsignal prekey bundle;
  - consumes one one-time prekey per device as for local lookups;
  - exposes no phone/name.
- `POST /_federation/v1/prekeys`:
  - requires a valid signed request from an allowed peer;
  - returns account address plus active device bundles;
  - unknown address/device bundle returns 404; auth failures return 401.
- `FederationService.resolvePeerPreKeys(peerDomain, localpart)`:
  - signs outbound request, validates response domain/localpart and device
    bundle shape.
- Tests: service prekey lookup through HTTP, signed request, allowlist and
  response shape; existing local prekey tests continue to pass.

Validation:

- server suite: **91 passed, 2 skipped (93)**; typecheck passes.

Still open:

- Remote lookup returns bundles but no envelope forwarding yet.
- Response is still authenticated by TLS + allowlist endpoint, not a
  peer-signed response.
- Federation signing key still shares the auth JWT key.
- No remote-contact UI or cross-org message delivery.
- No live two-server test.
