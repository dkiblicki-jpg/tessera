# iOS local-store tests for block and conversation deletion — 2026-12-31

Added two XCTest cases to `ios/Tests/TesseraCoreTests/LocalStoreTests.swift`:

- `testLocalBlockPersistsAndIsClearedWithContactRemoval`:
  - `LocalContacts.block`, `isBlocked`, `blockedAccountIDs`;
  - `unblock`;
  - contact removal clears the block.
- `testDeleteConversationRemovesOnlyThatConversation`:
  - inserts messages for two conversations plus an attachment and chunk;
  - deletes conversation A;
  - verifies only A's messages/attachment/chunks are removed and B remains.

These are written but **not compiled or executed** in this environment: no
Xcode/Swift toolchain is available. The macOS `ios-core-build` CI job remains
unobserved.

iOS core test count was 42 after these tests; two further AuthClient tests
bring it to 44. App tests remain 6 and unverified.
