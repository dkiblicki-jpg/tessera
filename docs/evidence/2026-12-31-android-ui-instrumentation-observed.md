# Android Compose UI instrumentation observed — 2026-12-31

The `ChatUiInstrumentedTest` Compose UI test is now actually observed on the
available API 37 emulator.

## Root cause of the previous skip

The 2024.12 Compose BOM pulled Espresso 3.5.0. On API 37 the test failed with:

```text
java.lang.NoSuchMethodException: android.hardware.input.InputManager.getInstance []
at androidx.test.espresso.Espresso.onIdle
```

The test had been gated `@SdkSuppress(maxSdkVersion = 35)` to avoid that
incompatibility. The API 35 system image was not installed; an attempted
`sdkmanager` install stalled at a zero-byte download, so API 35 could not be
used locally.

## Fix

- Added `androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")`
  (test-only dependency).
- Removed the `@SdkSuppress` gate from `ChatUiInstrumentedTest`.
- Ran on the existing `Medium_Phone_API_37.0` AVD:

```text
.\gradlew.bat :app:connectedDebugAndroidTest --no-daemon --stacktrace
Starting 1 tests on Medium_Phone_API_37.0(AVD) - 17
Finished 1 tests on Medium_Phone_API_37.0(AVD) - 17
BUILD SUCCESSFUL
```

## Result

- App Compose UI test: **1 test, 0 failures on API 37**.
- The test asserts the rendered chat screen: contact label, message,
  attachment Save action, safety-number card, composer Send and
  `Attach file (max 4 MB)`.
- Core instrumentation remains **10 tests, 0 failures on API 37** from the
  prior run.
- API 35 CI job `android-instrumentation` is still unobserved in this
  environment; it now no longer needs the SDK gate to run the UI test.

## Limitations

- The UI test still uses fake `ChatBackend`/`ChatUiState`; it does not exercise
  the real backend, network, passkey/Credential Manager, file picker, Save flow
  or real attachment decryption.
- Espresso 3.7.0 is a test-only dependency; no production code changes.
- API 35 image download was not completed; API 37 is the only observed target.
