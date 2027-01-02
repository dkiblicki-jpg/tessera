# Android pilot release runbook

Status: signed release artifacts are buildable and were smoke-tested on an
API 37 emulator; real-device E2E, hardware Key Attestation and production key
custody are not complete. Do not describe this as a Play Store or production
release.

## Signing

Release signing is fail-closed: either all four variables are set or none are.

```text
TESSERA_RELEASE_STORE_FILE
TESSERA_RELEASE_STORE_PASSWORD
TESSERA_RELEASE_KEY_ALIAS
TESSERA_RELEASE_KEY_PASSWORD
```

Generate a long-lived key in the operator's secret store (never in Git):

```sh
keytool -genkeypair -keystore upload.jks -storetype PKCS12 \
  -alias upload -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=<organization>, O=<organization>, C=<country>"
```

Build:

```sh
cd android
TESSERA_RELEASE_STORE_FILE=/secure/upload.jks \
TESSERA_RELEASE_STORE_PASSWORD='<store-password>' \
TESSERA_RELEASE_KEY_ALIAS=upload \
TESSERA_RELEASE_KEY_PASSWORD='<key-password>' \
./gradlew :app:assembleRelease :app:bundleRelease --no-daemon
```

Artifacts:

- `app/build/outputs/apk/release/app-release.apk` (one universal APK, all ABIs);
- `app/build/outputs/bundle/release/app-release.aab`.

Verify before distribution:

```sh
apksigner verify --verbose --print-certs \
  app/build/outputs/apk/release/app-release.apk
sha256sum app/build/outputs/apk/release/app-release.apk
```

The pilot build observed on 2027-01-02 was signed with a locally generated
**pilot** key (not a production key) and had certificate SHA-256:

```text
F0:2C:3A:03:D0:59:F7:7A:4A:EF:E3:26:21:59:1B:4B:4A:E9:24:09:12:C5:73:A0:E5:26:81:F4:84:AC:BF:99
```

That private key is deliberately outside Git. Back it up and restrict access;
losing it prevents updates to an installed pilot app. Generate a separate
production key for any later partner/Play distribution.

## Server alignment

The **same** SHA-256 fingerprint must be in the server's
`ANDROID_ASSETLINKS_SHA256`; the server:

- serves `/.well-known/assetlinks.json`;
- derives `android:apk-key-hash:` WebAuthn origins automatically;
- checks the app signing certificate in Android Key Attestation.

Changing the signing key requires updating the server configuration and
redistributing the app. Never mix APKs signed with different keys.

## Distribution without Play

Every signing key is blocked by Play Console availability constraints; use
MDM/sideload for the pilot:

1. distribute `app-release.apk` through the customer's MDM or controlled
   sideload;
2. verify SHA-256 and the signer certificate on the receiving side;
3. enroll the server URL, invite and TLS pins in the app;
4. update only with an APK signed by the same key and a higher versionCode.

If Play is later available through a foreign entity/partner, use the AAB and
Play App Signing; do not reuse the pilot keystore as the Play upload key unless
the custody plan says so.

## Device E2E checklist (not yet executed)

These require two physical Android devices and real customer servers:

- same-organization invite registration, passkey, TOTP and recovery;
- 1:1 text and attachment send/receive both directions;
- delivery/read receipts and safety-number comparison;
- cross-organization remote contact, resolve, text, attachment and receipt;
- reinstall/recovery/new-device approval and revoked-device behavior;
- hardware Key Attestation accepted; rooted/unlocked/emulator rejected;
- background/network loss, battery/doze and push-off pull behavior;
- R8 release crash/ANR check and TLS pinning against the real domain.

The API 37 emulator smoke test installed and launched the signed release APK
without a crash, but the emulator is not acceptable for hardware attestation or
final E2E acceptance. A later debug run with server config failed closed with
**Hardware security unavailable** because the emulator has no TEE/StrongBox;
the DPoP key, token stores and SQLCipher key require hardware-backed Keystore.
A software-only simulator profile would not validate this sprint's security
gate.

## Known release limits

- No Play distribution from RF; no Apple distribution.
- Push/SMS remain disabled for the invite-only pilot.
- The pilot key is local; production key custody is unresolved.
- No sustained performance/battery/network soak results yet.
- Real-device Key Attestation and two-server E2E remain gates.
