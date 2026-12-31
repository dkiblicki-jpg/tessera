# Recovery-code rotation evidence — 2026-12-31

Implemented end-to-end rotation of the ten single-use recovery codes.

## Server

- `POST /v1/account/recovery-codes/rotate` (bearer + DPoP):
  - body: `{ "code_hashes": [10 Argon2id PHC strings], "step_up_token": "..." }`;
  - returns `{ "count": 10 }`.
- `IdentityService.rotateRecoveryCodes`:
  - requires an active device;
  - verifies a step-up JWT bound to action `recovery.rotate` and to the
    account/device;
  - validates 10 unique `$argon2id$` hashes;
  - deletes all old codes and inserts the new ten in one transaction;
  - consumes the step-up grant once;
  - writes audit `account.recovery_codes.rotate`.
- Test `rotates recovery codes only after recovery.rotate step-up and consumes
  the grant`:
  - verifies the old ten hashes are replaced;
  - verifies a second use of the same step-up token fails.

Local result:

```text
pnpm test -- identity.test.ts
Tests 22 passed (22)
```

Full default suite:

```text
pnpm test
Test Files 11 passed | 2 skipped (13)
Tests 60 passed | 2 skipped (62)
```

## Android

- `TesseraAuthClient.rotateRecoveryCodes(hashes, stepUpToken): Int`.
- `AuthGateway`/`RealAuthGateway`.
- `AuthViewModel` step-up branch `recovery.rotate`:
  - generates 10 codes locally with Argon2id hashes (BouncyCastle);
  - sends only hashes;
  - exposes the plaintext codes once via `AppState.rotatedRecoveryCodes`;
  - clears them on dismiss.
- `AccountContent`: “Rotate recovery codes” + confirm dialog; the new codes are
  shown in a dialog with a “I stored them” action.
- Test `rotatesRecoveryCodesOnlyAfterStepUpAndShowsNewCodes`.
- Local build: `:app:testDebugUnitTest :app:assembleDebug` succeeded;
  `:app` 24 tests, 4 files, 0 failures.

## iOS

- `TesseraAuthClient.rotateRecoveryCodes(hashes:stepUpToken:)`.
- `RotateRecoveryCodesSheet`: passkey assertion + TOTP step-up, local
  `RecoveryCodes.generate()`, hashes-only network request, one-time display of
  new codes.
- `SettingsView` → Sessions → “Rotate recovery codes”.
- Not built or tested locally: no Xcode/Swift in this environment.

## Limitations

- iOS build/tests not run; the new sheet is unverified.
- Android unit test uses a fake gateway and fake passkey provider, not a real
  server/device.
- HTTP route is covered by `identity-http.test.ts`, including wrong-action
  rejection, invalid/duplicate hashes that leave the old codes and grant
  intact, missing step-up token, wrong hash count and step-up reuse rejection.
- UI does not confirm that the user copied the codes before dismissing; the
  plaintext is lost once the dialog is closed (as with registration).
- If the app is killed after the server rotates codes but before the user
  stores the plaintext, the old codes are already invalid and the new codes are
  gone. This is an operational risk; the current flow cannot recover them.
- No signed app/store gate, no external audit.
