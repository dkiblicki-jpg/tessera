# Sprint 6: iOS release configuration — 2027-01-02

## What is now prepared

- XcodeGen target is environment-driven for release:
  - `TESSERA_IOS_ASSOCIATED_DOMAIN`;
  - `TESSERA_IOS_AUTH_BASE_URL`;
  - `TESSERA_IOS_TLS_PINS`;
  - APNs and App Attest environments (`development` Debug,
    `production` Release);
  - support e-mail.
- Entitlements now use those build settings instead of hard-coded development
  values.
- `ios/scripts/release-archive.sh` validates required env, runs
  `xcodegen generate`, archives Release with automatic signing, exports an IPA,
  and can upload to App Store Connect with an API key.
- On-prem auth can optionally compose Android Key Attestation with Apple App
  Attest:
  - `APP_ATTEST_BUNDLE_ID`;
  - `APP_ATTEST_TEAM_ID`;
  - `APP_ATTEST_ALLOW_DEVELOPMENT`.
- `docs/runbooks/ios-release.md` documents signing, TestFlight, per-organization
  associated-domain constraints and the device/review gates.

## What was validated locally

- `project.yml` parses as YAML.
- `ios/scripts/release-archive.sh` passes `bash -n` syntax check.
- Existing unsigned iOS core/app CI source remains unchanged.
- server typecheck/build/tests pass after the optional on-prem App Attest
  composition.

## Not validated / external blockers

A signed iOS build, archive, IPA, TestFlight upload, App Attest production
verification, APNs production delivery, physical-device passkey/E2E and App
Store review were **not** performed: this Windows environment has no Xcode or
Apple Developer team/account.

No claim of a production iOS release is made. Android pilot release artifacts
remain the only signed mobile artifacts produced so far.
