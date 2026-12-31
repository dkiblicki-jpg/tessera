# Local chat deletion evidence — 2026-12-31

Users can delete one retained conversation locally without contacting the server.

## Android

- `LocalHistory.deleteConversation(conversationId)`:
  - deletes `local_messages` for the conversation;
  - deletes dependent `local_attachments`, `local_attachment_copies`;
  - deletes chunk/thumbnail ciphertext keyed by those attachments;
  - deletes matching `pending_notifications`;
  - returns a `PurgeResult` with notification ids.
- `TesseraCore.deleteConversation` vacuums SQLCipher when rows were deleted.
- `ChatBackend.deleteConversation` -> `AndroidChatBackend` -> `core.deleteConversation`.
- `ChatViewModel.deleteConversation`:
  - clears selected chat/messages/attachments/safety state;
  - refreshes conversations and contacts (contact is kept);
  - reports `Local chat deleted (N messages).`
- `ChatThreadScreen`:
  - “Delete chat” action + confirmation dialog;
  - explicitly local-only, not sent to the server;
  - cancels the single generic notification via `NotificationHelper.cancel`.
- Test `deleteConversationClearsSelectedChatAndKeepsContact` against the fake
  backend.
- Instrumentation test
  `deleteConversationRemovesOnlyThatConversationAndItsDependents` added to
  `StorageInstrumentedTest`: deletes conversation A, keeps conversation B,
  removes A's attachments/chunks/thumbnails and pending notification.
- Local build: `:app:testDebugUnitTest :app:assembleDebug` succeeded;
  `:core:compileDebugAndroidTestKotlin :app:compileDebugAndroidTestKotlin`
  succeeded; `:core:connectedDebugAndroidTest` on API 37 AVD passed
  **9 tests, 0 failures**, including this test.

## iOS

- `LocalHistory.deleteConversation(conversationID:)` deletes messages,
  attachment rows/copies and chunk ciphertext inside one SQLCipher transaction.
- `TesseraClient.deleteConversation(accountId:)`.
- `AppModel.deleteConversation(contact:)` deletes and reloads conversation
  summaries.
- `ChatView` menu: “Delete local chat” with destructive confirmation; the
  contact stays in the local contact list and the view dismisses after delete.
- Not built or tested locally: no Xcode/Swift in this environment.

## Limitations

- Delete is local-only. Opaque relay envelopes already uploaded are not
  recalled; they disappear by TTL/ack as usual. The peer keeps their copy.
- The contact is kept by design; use “Remove contact” (documented separately)
  when both the contact and its local chat should be deleted.
- On Android, the delete cancels the single generic notification id, not
  per-conversation notifications (the app currently uses one generic id).
- SQLCipher secure-delete/rewrite is not a cryptographic erasure guarantee for
  flash storage; `secure_delete=ON` and vacuum are best-effort compaction.
- No Compose UI test for the dialog; only the ViewModel path is covered.
- iOS deletion is unverified.
