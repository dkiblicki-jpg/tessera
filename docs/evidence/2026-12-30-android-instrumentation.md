# Android instrumentation evidence — 2026-12-30

Environment: Windows, JDK 21, Android SDK 35, Gradle 8.11.1, AVD
`Medium_Phone_API_37.0` (google_apis_playstore, x86_64), headless emulator.

Commands used:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :core:assembleDebug --offline --no-daemon
.\gradlew.bat :core:assembleDebugAndroidTest --offline --no-daemon
adb install -r -t core\build\outputs\apk\androidTest\debug\core-debug-androidTest.apk
adb shell am instrument -w -r com.tessera.core.test/androidx.test.runner.AndroidJUnitRunner
```

Result: `OK (7 tests)`.

Covered:

- SQLCipher database opens using the hardware-wrapped key path in
  `StorageInstrumentedTest` (the test supplies a deterministic 32-byte DEK for
  the at-rest assertion);
- database file does not start with the plaintext SQLite header;
- `PRAGMA secure_delete` and backup-exclusion assertion;
- retention purge removes messages, attachments, chunks, thumbnails and cache;
- `local_contacts`/conversation summary queries work on schema v5 with attachment
  key/owner/sha columns, contact other-device JSON and per-device attachment copies;
- v1→v5 migration creates contacts, adds attachment columns/other-device JSON
  and per-device copies, and preserves an existing message;
- Keystore/DpoP tests execute in fail-closed mode when hardware-backed keys are
  unavailable.

Defects found and fixed by this run:

1. `sqlcipher-android` 4.x requires explicit `System.loadLibrary("sqlcipher")`.
   Without it the process fails with `UnsatisfiedLinkError: nativeOpen`.
2. SQLCipher rejects `execSQL` for PRAGMAs that return row-sets; configuration
   now uses `rawQuery` for `foreign_keys`, `secure_delete` and
   `cipher_memory_security`.

Not proven by this run:

- physical-device StrongBox/TEE;
- SQLCipher integration on arm64 devices;
- app UI/auth/chat/network runtime flows (`:app` exists; Compose UI and
  real-backend flows are not runtime-tested here).

The Gradle `connectedDebugAndroidTest` task was also attempted but blocked on an
external dependency resolution in this environment; direct `adb install` plus
`am instrument` is the reproducible fallback in `android/scripts/run-instrumentation.ps1`.

CI now has an `android-instrumentation` job that runs
`:core:connectedDebugAndroidTest :app:connectedDebugAndroidTest` on an API 35
google_apis_playstore emulator. The app Compose UI test is API-35 gated; see
[Compose UI evidence](2026-12-30-android-ui-instrumentation.md).
That GitHub-hosted run has not been observed yet; the local result above remains
the evidence of record.
