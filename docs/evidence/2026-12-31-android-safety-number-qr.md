# Android safety-number QR evidence — 2026-12-31

Added Android parity with iOS safety-number display QR:

- `ChatBackend.safetyNumberScannable(peer)` exposes the libsignal `SafetyNumber`
  scannable bytes.
- `ChatUiState.safetyNumberScannable`; `ChatViewModel` refreshes it for
  select/send/attachment/retry/refresh and clears it for add/clear.
- `SafetyNumberQr` composable renders raw scannable bytes.
- `QrCode`/`SafetyNumberQr` share a `QRCodeWriter` renderer; raw bytes are
  mapped 1:1 through ISO-8859-1 with the `CHARACTER_SET` hint so the QR payload
  matches the iOS data QR.
- The chat safety-number card now shows text + QR + mark-verified.

Local verification:

```text
./gradlew.bat :app:testDebugUnitTest :app:assembleDebug --no-daemon --stacktrace
BUILD SUCCESSFUL
```

- `:app:testDebugUnitTest`: 21 tests, 4 files, 0 failures.
- `:app:assembleDebug`: built successfully after the QR encoder fix.
- `:core` tests were not rerun by this command (previously 73 JVM + 7
  instrumentation).

Limitations:

- No emulator/device verification of the QR image or scan interoperability with
  iOS.
- Safety-number QR is display-only; no safety-number scanner.
- QR rendering uses an ISO-8859-1 String round-trip for raw bytes; this must be
  verified by cross-platform scan tests before release.
- Contact discovery remains disabled; no phone-number lookup.
