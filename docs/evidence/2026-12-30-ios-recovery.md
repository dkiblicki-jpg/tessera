# iOS recovery flow evidence — 2026-12-30

`TesseraAuthClient` now exposes the lost-factor recovery protocol used by
Android/server:

- `startRecovery(phone:codes:)` — two recovery codes, delayed request, returns
  `requestId`, `claimSecret`, `notBefore`, `expiresAt`;
- `recoverPasskeyWithTotp(phone:totpCode:recoveryCode:)` — lost passkey;
- `recoverTotpWithPasskey(loginTicket:recoveryCode:)` — lost TOTP;
- `startRecoverySms` / `verifyRecoverySms` — SMS fallback for lost TOTP;
- `startRecoveryPasskeySms` / `verifyRecoveryPasskeySms` — SMS fallback for lost
  passkey;
- `claimRecovery`, `cancelRecovery`, `listRecoveryRequests`.

Test coverage:

- `AuthClientTests.testRecoveryStartClaimAndRequestList` checks the start body
  (`phone`, two `codes`), claim ticket parsing and authenticated request list.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).
- `ios-core-build` result still unobserved.

Limitations:

- No recovery UI / warning screens; no trusted-device UI.
- 72h recovery visibility and SMS fallback still depend on SMS and a trusted
  device (DEV-019).
- No live Twilio/recovery E2E.
