# Android Compose UI instrumentation evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :app:assembleDebug :app:assembleDebugAndroidTest --no-daemon
adb install -r -t app\build\outputs\apk\debug\app-debug.apk
adb install -r -t app\build\outputs\apk\androidTest\debug\app-debug-androidTest.apk
adb shell am instrument -w -r com.tessera.app.test/androidx.test.runner.AndroidJUnitRunner
```

Result:

- core instrumentation: **7 tests, 0 failures** on API 37;
- app Compose UI test APK builds and installs;
- at the time of this run, on API 37 the app UI test was skipped by
  `@SdkSuppress(maxSdkVersion = 35)` (`OK (0 tests)`) due to Espresso 3.5.0's
  API-37 incompatibility; this was later fixed with Espresso 3.7.0 and the test
  is now observed on API 37 (see
  [UI test observed](2026-12-31-android-ui-instrumentation-observed.md));
- CI job `android-instrumentation` targets API 35 and runs
  `:core:connectedDebugAndroidTest :app:connectedDebugAndroidTest`;
  the API-35 GitHub run has not been observed yet.

Coverage:

- `ChatUiInstrumentedTest` renders `ChatThreadScreen` with a fake
  `ChatBackend`/`ChatUiState`: contact label, message, attachment `Save` button,
  safety-number card, composer `Send` and `Attach file (max 4 MB)`.
- It does not run the network, passkey/Credential Manager, file picker, Save
  flow or real attachment decryption; it is a UI composition/state test.

Build note:

- The Compose test host requires `javax.inject` on this AGP/test-runner
  combination; it is added as `debugImplementation` + `androidTestImplementation`.
  It is never shipped in the release AAB.
- Espresso 3.5.0 used by the 2024.12 Compose BOM crashed on API 37 with
  `InputManager.getInstance` removed, hence the original API-35 gate. This was
  fixed on 2026-12-31 by pinning Espresso 3.7.0; see the new evidence.
