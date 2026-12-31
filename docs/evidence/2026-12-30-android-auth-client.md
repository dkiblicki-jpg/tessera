# Android Auth API client evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :core:assembleDebug --offline --no-daemon
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-instrumentation.ps1 -Offline
```

Results:

- JVM unit tests: **46 tests, 9 test files, 0 failures**;
- instrumentation: **5 tests, 0 failures** on API 37 x86_64 emulator;
- `assembleDebug` successful.

New Auth API coverage:

- `TesseraAuthClientTest`: complete-registration device shape and token save,
  DPoP `Authorization`/`ath`, refresh proof without `ath`/`Authorization`,
  401 → refresh → retry, 429/Retry-After and 409/404 mapping, unauthenticated
  lost-factor recovery requests.
- `DeviceRegistrationFactoryTest`: public libsignal bundle → registration JSON.
- `TotpGeneratorTest`: RFC 6238 vectors and 160-bit base32 secret.
- `RecoveryCodesTest`: 10 × 128-bit codes and Argon2id PHC output.
- `DpopProofTest`: proof shape, signature verification and tamper rejection.

Not verified:

- real `Credential Manager` passkey ceremony and asset-links/RP-ID setup;
- real HTTPS certificate/SPKI pinning of the auth base URL;
- real backend E2E, device registration against a live server, passkey and
  recovery flows on a physical device;
- hardware-backed Keystore/StrongBox (emulator fails closed).
