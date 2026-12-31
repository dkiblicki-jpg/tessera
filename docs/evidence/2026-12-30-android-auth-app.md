# Android auth/account app evidence — 2026-12-30

Environment: Windows, JDK 21, Android SDK 35, Gradle 8.11.1. The host
`~/.gradle/init.gradle` mirror was disabled for the build because its Maven
mirror timed out; Android settings now use Google Maven + Maven Central
(`PREFER_SETTINGS`).

Commands:

```powershell
cd android
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug --no-daemon --console=plain
```

Result:

- app unit tests: **19 tests, 3 files, 0 failures**;
- debug APK: built successfully (~670 MB current build, all ABIs included);
- `release` signing and store gates are not configured.
- API 37 emulator: `adb install -r -t` succeeded, `MainActivity` launched
  (`Status: ok`, process alive, no crash). With the debug build's intentionally
  empty auth config the app displayed **"Configuration required"** and opened no
  network connection; the accessibility dump is
  [2026-12-30-android-app-setup.xml](2026-12-30-android-app-setup.xml). A
  screenshot is black because `FLAG_SECURE` is enabled (also the expected
  privacy behavior); see
  [2026-12-30-android-app-setup.png](2026-12-30-android-app-setup.png).

Covered by unit tests:

- `AuthViewModelTest`: no-token welcome, active session opens the hardware-bound
  core and loads devices, passkey login preserves the server-suggested signal
  device id, hardware-Keystore failure is fatal/fail-closed;
- `WebAuthnJsonTest`: base64url UUID `user.id`/`userHandle` parsing and
  rejection of empty/invalid values.

Not verified:

- Credential Manager passkey ceremony, asset links, RP-ID/domain integration;
- real HTTPS certificate/SPKI pins;
- real backend registration/login, TOTP/recovery, pending/approve/step-up
  flows;
- physical StrongBox/TEE;
- app-to-app chat, attachments, push, WebSocket and signal session UI (not
  implemented).
