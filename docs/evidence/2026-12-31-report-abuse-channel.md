# Support-email abuse report channel — 2026-12-31

Adds a user-initiated report link on both clients. It does not upload message
content automatically and does not introduce server-side content moderation.

## Android

- `ReportAbuse` builds a `mailto:` link with:
  - reported routing ID;
  - app version and `android` platform;
  - a reminder that message content is not attached automatically.
- `ChatScreens`: **Report abuse** action next to Block, shown only when
  `BuildConfig.SUPPORT_EMAIL` is non-empty.
- Config: `SUPPORT_EMAIL` Gradle property/environment value.
- Test `ReportAbuseTest` verifies the prefilled link and absence of automatic
  message content.
- `:app` **35 tests, 6 files, 0 failures**; `assembleDebug` — BUILD SUCCESSFUL.
- If the support address is unset, the action is hidden. If no mail app is
  installed, the intent failure is handled with a Toast.

## iOS

- `ReportAbuse` builds a `mailto:` URL with the routing ID, version and
  platform.
- `AppConfig` reads `TesseraSupportEmail`; empty disables the action.
- `ChatView`: **Report abuse** action + confirmation alert; opens the mail app.
- Test `ReportAbuseTests` added (not compiled/executed; no Xcode).
- iOS app tests written: **7**.

## Privacy/store effect

- This is a **support-email report channel**, not a server moderation system.
- The user chooses what to write; the app does not attach messages.
- Local block remains the in-app control. Server content moderation and a
  structured report intake remain absent (`DEV-010` remains OPEN).

## Limitations

- Requires a real, monitored support mailbox; no mailbox is configured in this
  repository/build.
- No in-app tracking of reports, no SLA, no server-side triage.
- Mail app presence/behavior is not tested on a real device.
- iOS code is uncompiled.
- This may help store submission, but it does not guarantee compliance with
  Apple/Google UGC review; legal/product review is required.
