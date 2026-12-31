# Clear retained local history evidence — 2026-12-31

Adds an explicit "clear retained chat history" action on both clients. It
deletes message/attachment ciphertext but keeps contacts, blocks and Signal
sessions, unlike account deletion/sign-out.

## Android

- `LocalHistory.purgeAll()` deletes messages, attachments, copies, chunks,
  thumbnails and pending notifications; returns `PurgeResult` with notification
  ids.
- `TesseraCore.purgeAllHistory()` + SQLCipher vacuum.
- `ChatBackend.clearHistory()` -> `AndroidChatBackend`.
- `ChatViewModel.clearHistory()` clears selected/messages/attachments/
  conversations; keeps contacts; reports counts.
- `AccountContent`: "Clear retained chat history" + confirmation; cancels the
  single generic notification.
- Test `clearHistoryRemovesMessagesAndConversationsButKeepsContacts`.
- Instrumentation `purgeAllRemovesHistoryButKeepsContactsAndBlocks`.
- Local build/test:
  - `:core:testDebugUnitTest` — 74 tests, 0 failures.
  - `:app:testDebugUnitTest` — 30 tests, 5 files, 0 failures.
  - `:core:connectedDebugAndroidTest` on API37 — **10 tests, 0 failures**.
  - `:app:assembleDebug` — BUILD SUCCESSFUL.

## iOS

- `AppModel.clearHistory()` calls `client.history.purgeAll()` and reloads.
- `SettingsView`: "Clear retained chat history" + destructive confirmation.
- Existing `LocalHistory.purgeAll` test remains; no new iOS test.
- Not compiled/tested locally (no Xcode/Swift).

## Limitations

- Local-only; relay envelopes and peer copies are unaffected.
- Contacts, blocks and Signal sessions are intentionally kept; only
  message/attachment history is removed.
- Android instrumentation verifies SQLCipher purgeAll; iOS is unverified.
- `secure_delete=ON` + SQLCipher vacuum is not cryptographic erasure for flash
  storage.
- Generic notification is cancelled; no per-conversation notifications exist.
- No Compose UI test for the dialog.
