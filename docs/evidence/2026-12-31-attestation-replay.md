# Attestation replay cache evidence — 2026-12-31

Added a server-side one-shot replay cache for device attestation tokens.

## Behavior

- After the configured verifier accepts a token, the server stores only
  `SHA-256(token)` in accounts-DB table `attestation_replays` with
  `expires_at = now + 10 minutes`.
- A second presentation of the same token is rejected with
  `attestation_replayed` (HTTP maps attestation errors to 403).
- Expired rows are deleted opportunistically before insert.
- No token, account id, device id, platform or verdict is stored in this table.
- Migration: `server/migrations/accounts/005_attestation_replays.sql`; the
  production migration runner picks it up by filename. Test setup applies it
  explicitly.
- Only when an attestation verifier is configured; the no-attestation dev path
  is unchanged.

## Why

- Play Integrity tokens were previously not challenge-bound; their
  timestamp/package/device verdict alone could otherwise be replayed within the
  age window. They are now bound via `requestDetails.nonce` to the ticket
  (see [challenge binding](2026-12-31-play-integrity-challenge-binding.md)).
- App Attest is challenge-bound, but one-shot replay protection is still the
  intended policy.
- The cache is persistent in the accounts DB, so it works across auth
  instances rather than only in one process.

## Verification

```text
pnpm test -- identity.test.ts
Tests 24 passed (24)
```

Full default suite:

```text
pnpm test
Test Files 11 passed | 2 skipped (13)
Tests 68 passed | 2 skipped (70)
```

Typecheck:

```text
pnpm typecheck
```

## Limitations

- The cache only prevents a second use; if an attacker uses a captured token
  first, the legitimate flow receives `attestation_replayed`.
- Play Integrity token is now bound to the auth ticket via the nonce; the
  replay cache remains defense-in-depth for the same ticket.
- App Attest token replay across different tickets is already prevented by the
  challenge binding; the cache is defense-in-depth.
- No live Google/Apple credentials or provider E2E was run; the verifier paths
  are unchanged.
- The 10-minute TTL is not configurable and is not a guarantee that a token is
  rejected after its TTL if a verifier would still accept it.
- No rate-limit or audit event for replay attempts.
