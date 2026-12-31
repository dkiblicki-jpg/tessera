# iOS push-token registration evidence — 2026-12-30

Added to `TesseraAuthClient`:

- `registerPushToken(provider: "apns", token:)` → authenticated
  `POST /v1/push-tokens`, returns `{id, provider}`;
- `deletePushToken()` → authenticated `DELETE /v1/push-tokens`.

Test:

- `AuthClientTests.testPushTokenRegistrationAndDeletion` verifies the body
  (`provider`, `token`), DPoP authorization, response parsing and the delete
  method/path.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).

Limitations:

- The XcodeGen `TesseraApp` now contains AppDelegate device-token forwarding;
  `TesseraPushCoordinator` handles `UNUserNotificationCenter` permission and
  generic notification presentation. No signed production APNs entitlement,
  no real token registration/device E2E.
- No real APNs production credentials, no APNs provider integration test, no
  device E2E.
- Server APNs provider remains unverified with production credentials
  (DEV-017).
