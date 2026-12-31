# Play Integrity challenge binding evidence — 2026-12-31

Play Integrity tokens are now bound to the one-time registration/login
challenge (ticket), closing the previous "not challenge-bound" gap.

## Android

- `AttestationProvider.token(challenge: String)` instead of `token()`.
- `TesseraAuthClient` passes the registration/login ticket to both
  `completeRegistration` and `verifyLoginTotp` prompts.
- `PlayIntegrityAttestation` requests a standard Play Integrity token with
  `setNonce(base64url(SHA-256(challenge)))` (no padding).
- `playIntegrityNonce` is a pure function with a fixed test vector
  (`ticket-1` → `c3zmD8z52oifRgXAogR5tQLrjtl-e_O12xKVzNNQsbs`).
- `TesseraAuthClientTest` asserts that the provider receives the actual ticket.

## Server

- `PlayIntegrityVerifier` computes `base64url(SHA-256(challenge))` and requires
  the token's `requestDetails.nonce` (standard API) or `requestHash` (classic
  API) to match.
- A mismatch yields `play_integrity_challenge_mismatch` and is mapped to
  `attestation_failed`/403.
- This is additive to the replay cache in `attestation_replays` (hash-only,
  10 min): a token cannot be replayed across a different ticket or the same
  ticket.

## Verification

```text
server: pnpm test -- attestation.test.ts identity.test.ts
Tests 30 passed (30)
```

```text
Android: :core:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug
core 74 tests, app 29 tests, BUILD SUCCESSFUL
```

## Limitations

- App Attest is already challenge-bound; no iOS code change was needed.
- Live Google Play Integrity credentials and a real provider token were not
  exercised. The server verifier and nonce derivation are covered by unit tests
  only.
- The Play Integrity response may contain both `nonce` and `requestHash`; the
  server checks `requestHash` first if present, then `nonce`.
- The nonce is the auth ticket, so its secrecy/lifetime is the ticket's
  lifetime. A captured ticket plus captured token could still be submitted
  before the ticket is consumed; the replay cache limits one use.
- No challenge-binding test against the real Google API.
