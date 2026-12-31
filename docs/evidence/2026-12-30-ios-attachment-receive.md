# iOS attachment receive evidence — 2026-12-30

Added:

- `AttachmentChunkFrame`/`AttachmentCodec` matching Android's
  `__TESSERA_ATTACHMENT_V1__` frame, including recipient device, file id/key,
  SHA-256, chunk metadata, ciphertext and optional sync conversation.
- `ChatTransport.receive` now:
  - decodes attachment frames;
  - requires the local device as recipient;
  - accepts a sync frame only from the local account on another device;
  - persists `LocalMessage`, `LocalAttachment` and encrypted chunk in SQLCipher;
  - acks after persistence.
- `LocalHistory` adds `local_attachments`, `local_attachment_chunks`,
  `insertAttachment`, `insertChunk`, `attachmentForMessage`,
  `attachmentChunks`.
- `AttachmentCipher` is the Android/spec-compatible version from the previous
  step; receive test decrypts the stored metadata/chunk back to plaintext.

Tests:

- `ChatTransportTests.testReceivesAttachmentChunkAndPersistsMetadata`:
  - real libsignal session, envelope + attachment chunk;
  - receive, persist, ack;
  - metadata check, recipient AAD check and decrypt to `secret`.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).

Remaining:

- Attachment **send**, per-device copies/retry and self-device fan-out were
  added in the following step (`2026-12-30-ios-attachment-send.md`).
- Thumbnails/AV, UI and attachment history views are not implemented.
- iOS send → Android receive E2E is not tested.
