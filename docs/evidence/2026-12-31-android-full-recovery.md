# Android full 72h recovery evidence — 2026-12-31

Added Android parity for lost passkey + lost TOTP:

- Core `PendingRecoveryRequest`/`RecoveryRequestStore` and
  `EncryptedRecoveryRequestStore`:
  - request id, claim secret and `not_before` stored encrypted under a
    hardware-backed Android Keystore AES key;
  - separate prefs/key alias from auth tokens; no plaintext claim secret.
- `AppDependencies` wires the store; `AuthViewModel` accepts it.
- `AuthViewModel`:
  - `showRecovery()` restores a pending request after app restart;
  - `beginFullRecovery()` enters the start screen;
  - `startFullRecovery(phone, code1, code2)` calls `/auth/recovery/start`,
    persists the request and shows the 72h waiting state;
  - `claimFullRecovery()` calls `/auth/recovery/claim`, clears the pending
    request, wipes local device data/preferences/tokens and moves into the
    registration flow at the passkey step (register ticket from claim).
- `TesseraApp` recovery UI:
  - “Lost both factors (72h recovery)”;
  - phone + two recovery codes;
  - waiting screen with `not_before` and Claim;
  - trusted-device cancel remains in the pending recovery list.
- The old “this build does not include waiting/claim” message is removed.

Verification (local):

```text
./gradlew.bat :app:testDebugUnitTest :app:assembleDebug --no-daemon --stacktrace
BUILD SUCCESSFUL
```

- `:app:testDebugUnitTest`: 23 tests, 4 files, 0 failures; new
  `fullRecoveryStartsPersistsAndClaimMovesToRegistration` covers start persistence,
  waiting state, claim -> registration ticket, local wipe and store clear.
- `:app:assembleDebug` succeeds.
- `:core` tests were not rerun by this command (previously 73 JVM + 7
  instrumentation).

Limitations:

- No emulator/device verification of Android Keystore AES decryption or the
  waiting/claim UI.
- No server E2E; `startRecovery`/`claimRecovery` are tested through a fake
  gateway only.
- The short-lived registration ticket returned by claim is in memory only; if
  the app is killed after claim and before completing passkey/TOTP/recovery
  enrollment, the user may need support. Persisting it securely is a follow-up.
- Local wipe after claim ignores errors (`runCatching`); a failed wipe is not
  surfaced.
- No signed AAB/Play gate; recovery SMS/network paths are not E2E.
