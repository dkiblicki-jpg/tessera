# iOS local contacts and conversation summaries evidence — 2026-12-30

Added:

- `LocalContacts`/`LocalContact`:
  - local-only SQLCipher contact book for manual QR/invite routing ids;
  - account id, routing id, device UUID, Signal device id, display name and
    other active devices (JSON);
  - `upsert` preserves display name/other devices on empty fields;
  - `list`, `get`, `remove`;
  - no raw address book, no phone upload, contact discovery remains disabled
    (DEV-002).
- `ConversationSummary` and `LocalHistory.conversations(now:)`:
  - latest non-expired message per conversation;
  - body, direction, status, received time and message id;
  - ordered by latest message.
- `TesseraClient.contacts` is wired at open.

Tests:

- `LocalStoreTests.testLocalContactsUpsertListAndRemove`;
- `LocalStoreTests.testConversationSummaryUsesLatestNonexpiredMessage`;
- `LocalStoreTests.testPurgeAllAndRemoveAllWipeLocalState` (attachment metadata
  and blob removal);
- `LocalStoreTests.testSignalStoreWipeClearsKeyValueStorage` (SQLCipher Signal
  KV wipe);
- `LocalStoreTests.testSafetyNumberVerificationPersistsAcrossUpsert`;
- fixtures use a temporary SQLCipher database with a 32-byte key.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).

Limitations:

- No contact discovery / phone-number lookup (manual routing id only).
- No UI or contact detail/safety-number verification screen.
- No contact merge/address book integration; automatic expired contact cleanup
  is not implemented.
