# iOS APNs coordinator evidence — 2026-12-30

Added `TesseraPushCoordinator` (`@MainActor`, `UNUserNotificationCenterDelegate`):

- requests `.alert/.badge/.sound` authorization and calls
  `UIApplication.shared.registerForRemoteNotifications()`;
- `handleDeviceToken` converts the opaque APNs token to lowercase hex and
  uploads it via `TesseraAuthClient.registerPushToken(provider: "apns")`;
- `disable` unregisters remote notifications and deletes the server token;
- is the notification-center delegate: foreground generic alerts use
  `.banner/.list`, a notification tap calls `onOpen` which must trigger a pull;
- the notification payload is generic; no sender/content is trusted.

Tests:

- `PushNotificationCoordinatorTests` checks APNs token hex encoding.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).

Limitations:

- The XcodeGen `TesseraApp` target now has AppDelegate forwarding and a
  development `aps-environment` entitlement placeholder; no signed production
  entitlement/profile.
- No production APNs credentials, no device E2E, no background notification
  delivery test; the app target build has not been observed.
- Server APNs provider remains unverified with production credentials
  (DEV-017).
