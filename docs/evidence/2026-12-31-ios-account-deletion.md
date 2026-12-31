# iOS account deletion and local wipe evidence — 2026-12-31

Added:

- `DeleteAccountSheet` in `TesseraApp`:
  - warning about irreversible server deletion and local wipe;
  - passkey assertion + TOTP step-up with action `account.delete`;
  - calls `TesseraSession.deleteAccount(stepUpToken:)`.
- `TesseraSession.deleteAccount`:
  - calls `TesseraAuthClient.deleteAccount`, which clears auth tokens;
  - releases the client even when local wipe reports an error (server deletion
    already succeeded);
  - wipes local message/attachment/contact/Signal state.
- `TesseraClient.wipeLocalData`:
  - `LocalHistory.purgeAll` (messages, attachment metadata, chunks, copies);
  - `LocalContacts.removeAll`;
  - `LocalAttachmentStore.removeAll`;
  - `TesseraSignalStore.wipeAll` over SQLCipher key-value storage.
- Fixed `LocalHistory.purgeExpired`: expired messages now also delete
  `local_attachment_chunks`, `local_attachment_copies` and
  `local_attachments` rows, not only `local_messages`.
- `AppModel` clears push/wake/recovery Keychain and returns to auth after
  deletion.
- `SettingsView` has a Danger zone → Delete account entry.

Tests:

- `LocalStoreTests.testPurgeAllAndRemoveAllWipeLocalState`:
  - message + attachment metadata/chunk/copy/contact;
  - `purgeAll` removes metadata; `removeAll` removes contacts and blobs.
- `LocalStoreTests.testSignalStoreWipeClearsKeyValueStorage`:
  - SQLCipher Signal store identity before wipe; `wipeAll` clears KV.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).
- App target has no tests.

Limitations:

- No signed/device test; deletion/step-up and local wipe are unobserved.
- The SQLCipher file and its SE-wrapped DEK remain in place (empty after wipe);
  the local blob files, Signal KV, messages, contacts, tokens and recovery
  Keychain entries are removed.
- Server deletion was unit-tested earlier; iOS deletion E2E is not verified.
- The app's DPoP device key and Keychain service metadata are not removed by
  these account-deletion paths.
