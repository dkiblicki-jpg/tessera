# iOS signed release / TestFlight runbook

Status: the source, XcodeGen release settings, App Attest/APNs entitlements,
privacy manifest and an archive script are in the tree. A signed IPA,
TestFlight build and device E2E are **not** present. An Apple Developer Program
team, macOS/Xcode, App Store Connect app and signed app profile are external
inputs.

## Blocker summary

- Apple Developer Program / Team ID and App Store Connect app.
- Signing certificate/provisioning profile for `com.tessera.app`.
- Associated Domains capability matching each organization's WebAuthn RP ID.
- App Attest and Push Notifications capabilities + production APNs key.
- A Mac/Xcode runner with `xcodegen` and `xcodebuild`.

The current RF/Apple distribution constraint still applies; a foreign entity or
partner is needed for any public App Store/TestFlight distribution.

## Per-organization associated domain

Associated Domains (`webcredentials:<domain>`) and the WebAuthn RP ID are
bound to the server's public domain. Apple does not support a wildcard that
would cover arbitrary customer domains. A build therefore targets one
organization domain (or an explicitly enumerated set in that build's
entitlement); there is no single build that dynamically discovers arbitrary
customer domains. This is an architectural constraint of self-hosted passkeys on
iOS, not a missing build flag.

## Build configuration

XcodeGen writes these build settings into Info.plist and entitlements:

- `TESSERA_IOS_ASSOCIATED_DOMAIN` — required for a real build;
- `TESSERA_IOS_AUTH_BASE_URL` and `TESSERA_IOS_TLS_PINS` — required by
  `AppConfig` at runtime;
- `TESSERA_IOS_APS_ENVIRONMENT` and
  `TESSERA_IOS_APP_ATTEST_ENVIRONMENT` — `development` in Debug,
  `production` in Release/TestFlight;
- `TESSERA_IOS_SUPPORT_EMAIL` — optional.

The app's App Attest provider sends `{keyId, attestation}` bound to the
one-time auth ticket; the server verifies it. The server-side on-prem option
is:

```text
APP_ATTEST_BUNDLE_ID=com.tessera.app
APP_ATTEST_TEAM_ID=<10-character team id>
APP_ATTEST_ALLOW_DEVELOPMENT=false
```

Set both bundle and team or neither. Release/TestFlight uses the production
App Attest environment.

## Archive and TestFlight upload

On a Mac/Xcode host:

```sh
cd ios
export TESSERA_IOS_TEAM_ID=ABCDE12345
export TESSERA_IOS_ASSOCIATED_DOMAIN=messenger.example.org
export TESSERA_IOS_AUTH_BASE_URL=https://messenger.example.org
export TESSERA_IOS_TLS_PINS='sha256/...,sha256/...'
export TESSERA_IOS_SUPPORT_EMAIL=support@example.org
./scripts/release-archive.sh
```

The script runs `xcodegen generate`, archives the Release scheme with
automatic signing (`-allowProvisioningUpdates`), and exports an IPA. To upload
directly to App Store Connect, also set:

```text
ASC_API_KEY_PATH=/secure/AuthKey_XXXXXXXXXX.p8
ASC_API_KEY_ID=XXXXXXXXXX
ASC_API_KEY_ISSUER_ID=...
TESSERA_IOS_DESTINATION=upload
```

The API key is an App Store Connect team key, not an app signing key. Keep it
outside Git. First run TestFlight internal/closed testing, then the external
beta review gate.

## Device E2E checklist (not executed)

- install signed build on a physical iPhone with the matching App Attest
  production entitlement;
- invite + passkey + TOTP registration; App Attest server verification;
- APNs token registration and generic wake;
- same-org 1:1 text/attachment/receipts;
- cross-org resolve/text/attachment/receipts and safety-number verification;
- reinstall/new-device approval/recovery and revoked-device behavior;
- screenshot/FLAG equivalent privacy behavior, network loss and battery/soak.

## Remaining gates

- Apple team/account and signing profile;
- App Store Connect app, privacy answers, support/privacy URLs and review;
- real device App Attest/APNs/passkey tests;
- signed IPA/TestFlight build tied to a commit;
- iOS SBOM and privacy-manifest review of all dependencies.

The unsigned macOS simulator CI build is not a substitute for these gates.
