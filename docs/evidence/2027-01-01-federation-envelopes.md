# Federation envelope delivery slice — 2027-01-01

Implemented server-side envelope delivery between allowlisted organizations:

- relay internal hook:
  - `InternalAuthenticator.authenticate(..., requiredScope)` with
    `relay.enqueue` scope;
  - `POST /internal/relay/envelopes` inserts an accepted envelope into the
    local relay, with the disk/valve checks, wake handling and quota/conflict
    errors of the normal relay path;
  - internal hook is not exposed by Caddy.
- auth → relay:
  - `HttpRelayEnqueuer` signs a short-lived `internal+jwt` with
    `scope: relay.enqueue` and posts to the relay internal endpoint.
- federation envelope:
  - `POST /_federation/v1/envelopes` verifies the signed request, checks the
    recipient routing id is an active local device, and enqueues the opaque
    ciphertext via the relay internal hook;
  - `FederationService.submitEnvelope(peerDomain, envelope)` signs and sends
    the envelope to an allowlisted peer.
- configuration:
  - `RELAY_INTERNAL_ENQUEUE_URL` added to hosted/on-prem configs and compose;
  - relay internal URLs now accept the compose-internal `http://relay` host
    (hosted remains HTTPS).
- tests:
  - relay internal enqueue scope/replay;
  - signed federation envelope delivery to an active device;
  - outbound `submitEnvelope` signing/serialization.

Validation:

- server suite: **94 passed, 2 skipped (96)**; typecheck passes.

Still open:

- No local device-facing API yet for remote prekey lookup/sending; Android
  cannot originate a cross-org message through these endpoints.
- No receipts forwarding.
- Federation envelope responses are authenticated by TLS + allowlist, not by a
  server-signed response.
- Federation signing key still shares the auth JWT key.
- No live two-server delivery test; no remote-contact UI.
