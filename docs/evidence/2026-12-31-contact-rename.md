# Local contact rename evidence — 2026-12-31

## Android

- `ChatThreadScreen` now has a “Rename” action next to Back/Refresh.
- Rename dialog:
  - shows the current local display name;
  - explains that the name is local-only;
  - calls `ChatViewModel.rename(contact, name)`;
  - closes after the operation starts.
- `ChatViewModel.rename` already persisted through
  `ChatBackend.renameContact` -> `LocalContacts.rename`; the existing
  `markVerifiedAndRenameUpdateTheSelectedContact` JVM test covers the
  ViewModel/backend path.
- Local build: `:app:testDebugUnitTest :app:assembleDebug` succeeded;
  `:app` 24 tests, 0 failures.

## iOS

- `ChatView` now has a trailing contact-action menu:
  - “Rename contact” opens an alert with a local-name field;
  - “Safety number” remains available from the same menu.
- `AppModel.renameContact(contact:name:)` calls
  `client.contacts.upsert(peer:displayName:)` and reloads contacts.
- `ChatView` reads the latest contact from `AppModel.contacts` so the title and
  safety-number screen update after rename.
- Not built or tested locally: no Xcode/Swift in this environment. The
  `NavigationLink` inside `Menu`, the alert, and the menu presentation are
  unverified.

## Limitations

- Rename is local display metadata only; it is not uploaded to the server and
  does not change the routing id.
- Local conversation deletion and contact removal are documented separately in
  [local chat deletion](2026-12-31-local-chat-deletion.md) and
  [contact removal](2026-12-31-contact-removal.md).
- Android rename UI has no dedicated Compose UI test; only the ViewModel path
  is covered.
- iOS app tests do not cover rename.
