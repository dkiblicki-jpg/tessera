# Sprint 5: Android pilot release artifacts — 2027-01-02

The release signing hook was exercised with a locally generated **pilot**
keystore (not a production key, not committed to Git). The APK/AAB were built
with R8/lintVital and installed on an API 37 emulator.

## Artifacts

- universal APK: `android/app/build/outputs/apk/release/app-release.apk`;
  **660,131,868 bytes**;
- AAB: `android/app/build/outputs/bundle/release/app-release.aab`;
  **181,861,533 bytes**;
- package `com.tessera.app`, versionCode `1`, versionName `0.1.0`, minSdk 29,
  targetSdk 35.

SHA-256:

```text
APK 9b830466807d800e6543ec887361647b990e34d6276b3ea75ebeeef7790070ac
AAB 23f0774f919a4a5ee29e436ec3282d7b2a44c8eeef117c982ccb5d479d8aaf89
```

`apksigner verify --verbose --print-certs` reports a valid APK Signature Scheme
v2 signature and one signer with certificate SHA-256:

```text
F0:2C:3A:03:D0:59:F7:7A:4A:EF:E3:26:21:59:1B:4B:4A:E9:24:09:12:C5:73:A0:E5:26:81:F4:84:AC:BF:99
```

The pilot keystore is outside the repository; losing it prevents updates to the
installed pilot app. A production key and custody plan remain an operator
decision.

## Server alignment

The local on-prem deployment was configured with the pilot fingerprint in
`ANDROID_ASSETLINKS_SHA256`; the server:

- served `/.well-known/assetlinks.json` with that fingerprint;
- automatically derived the Android passkey origin
  `android:apk-key-hash:8Cw6A9BZ93pK7-MmIVkbS0rpJAkSxXOg5SaB9ISsv5k`;
- uses the same digest for Key Attestation signing-certificate validation.

The emulator smoke installed the signed APK, launched
`com.tessera.app/.MainActivity`, and the process stayed alive with no
`AndroidRuntime` fatal error. Screenshot output was black because the app uses
`FLAG_SECURE`; this is expected, not a rendering test.

## Not verified

- Real physical-device E2E (same-org and cross-org text/attachments/receipts;
  safety numbers; reinstall/new-device/recovery).
- Hardware-backed Key Attestation acceptance and rooted/unlocked/emulator
  rejection on real hardware.
- Performance/battery/network soak and R8 crash/ANR matrix on devices.
- Play distribution (blocked by the RF/account constraint); the AAB is for a
  future foreign entity/partner.
- Production signing key/Play App Signing and MDM enrollment.

The emulator is explicitly not acceptable for the hardware-attestation or final
release gate.

## Simulator closure attempt (2027-01-02, later run)

An API 37 emulator was configured with the debug app, a local test credential
provider and a server test configuration. The app still failed closed before
registration with:

```text
Hardware security unavailable
This device did not provide a hardware-backed Android Keystore key. Tessera
refuses to create local storage or an auth key in software-only mode.
```

That is the intended production behavior: the DPoP key, token/recovery stores
and SQLCipher database key all require hardware-backed Keystore. The emulator
has no TEE/StrongBox, so it cannot complete auth/chat E2E without a test-only
software-key/attestation bypass. Such a bypass would not satisfy Sprint 5's
hardware security gate and was not merged.

The existing core instrumentation suite still passes on this emulator:
**10 tests, 0 failures**. Instrumentation with test-only keys is not a release
acceptance substitute.
