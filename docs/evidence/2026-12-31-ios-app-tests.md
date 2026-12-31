# iOS app unit tests evidence — 2026-12-31

Added:

- XcodeGen `TesseraAppTests` unit-test target with `TEST_HOST`/`BUNDLE_LOADER`
  pointing at `TesseraApp.app`, plus `TesseraApp` scheme test action.
- `ContactQRTests` (3):
  - payload round-trip for `tessera://contact/<routingId>`;
  - manual routing id and empty/empty-path rejection;
  - non-contact URL passthrough as manual input.
- `AppConfigTests` (3):
  - HTTPS URL, two SPKI pins and device name parse;
  - HTTP/missing URL rejection;
  - pin count/malformed pin rejection.
- `AppConfig.fromBundle()` now delegates to testable `parse(info:)`.
- `ReportAbuseTests` (1): prefilled `mailto:` includes routing id/version and
  no automatic message content.
- iOS `AddContactView` now accepts the same optional local display name as
  Android, and passes it to `LocalContacts.upsert`.

CI:

- `ios-app-build` now runs `xcodebuild ... test` instead of `build`, covering
  the app target and 7 app unit tests (ReportAbuse added 2026-12-31).
- Result is still unobserved.

Limitations:

- No local Xcode; the app/test target builds and tests were not run here.
- No UI tests, no simulator UI/device tests, no signed app/TestFlight.
- App tests cover ContactQR/AppConfig/ReportAbuse; AppModel, views, recovery,
  passkey/step-up/account-deletion and QR scanner are untested.
- The unit-test host launches `TesseraApp`; its Info.plist has empty AUTH
  configuration, so the host must not require network/auth for unit tests.
