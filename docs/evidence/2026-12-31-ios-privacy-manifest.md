# iOS privacy manifest — 2026-12-31

Added `ios/TesseraApp/PrivacyInfo.xcprivacy`:

- `NSPrivacyTracking` = false;
- empty tracking domains;
- `NSPrivacyAccessedAPICategoryFileTimestamp` with reason `C617.1`
  (accessing timestamps of files inside the app container), matching
  `LocalAttachmentStore`'s `contentModificationDateKey` cleanup.

The app does not currently use `UserDefaults`, `ProcessInfo.systemUptime`,
disk-space APIs or other declared required-reason categories in its Swift
sources (searched). A final dependency/SDK manifest audit is still required
for libsignal, SQLCipher, Firebase and other embedded SDKs; the app has not
been compiled with Xcode locally.

This does not itself complete App Store privacy review; App Privacy answers
still follow [data-safety.md](../data-safety.md).
