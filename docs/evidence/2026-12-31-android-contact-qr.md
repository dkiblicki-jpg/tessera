# Android contact QR evidence — 2026-12-31

Added Android parity with the iOS contact QR flow:

- `ContactQR` in `:app`:
  - payload `tessera://contact/<routingId>` (same as iOS);
  - parser accepts the payload/URL and a manually entered routing id.
- `AddContactDialog`:
  - `Scan QR` launches `zxing-android-embedded` `ScanContract`/`ScanOptions`;
  - result fills the routing id;
  - displays the current device's contact QR and routing id;
  - retains the local display-name field.
- `ChatBackend` exposes `ownRoutingId`; `ChatUiState` carries it; the
  production backend returns the stored device routing id.
- Manifest adds `CAMERA`; dependency `com.journeyapps:zxing-android-embedded:4.3.0`
  alongside `com.google.zxing:core:3.5.3`.

Verification (local):

```text
./gradlew.bat :app:testDebugUnitTest :app:assembleDebug --no-daemon --stacktrace
BUILD SUCCESSFUL
```

- `:app:testDebugUnitTest`: 21 tests, 4 files, 0 failures; new
  `ContactQRTest` covers payload round-trip, manual routing id and empty input.
- `:app:assembleDebug` succeeds.
- `:core` tests were not rerun by this command (previously 73 JVM + 7
  instrumentation).

Limitations:

- No emulator/physical-device QR scan; camera permission and scanner activity
  are not runtime-verified.
- Contact QR contains only the opaque routing id; contact discovery remains
  disabled (DEV-002).
- The scanner/payload does not verify a safety number; safety-number QR remains
  display-only on both apps.
- `zxing-android-embedded` adds a camera/scanner dependency; SBOM must include
  it and the release AAB/Play gate is still not run.
