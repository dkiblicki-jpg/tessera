# iOS attachment send evidence — 2026-12-30

`ChatTransport.sendAttachment` now:

- caps at 4 MiB and 60 chunk uploads per send;
- encrypts separately for every recipient device and every own self-sync
  device with its own file key and AAD recipient;
- fans out to recipient devices (primary + other devices) and own devices
  (with `syncConversation`);
- persists the local message, primary `LocalAttachment`, per-device
  `LocalAttachmentCopy` and encrypted chunks;
- uploads chunk frames over the existing Signal sessions;
- marks the message `sending` until uploads finish, then `sent`.

`ChatTransport.retryAttachment` re-sends every stored copy (chunks + target
Signal device + self-sync flag), so a partial fan-out can be repaired without a
new message.

Tests:

- `ChatTransportTests.testSendsAndReceivesAttachment` uses a real libsignal
  session and in-memory relay/directory/history:
  - per-device copy created and uploaded;
  - receiver decrypts the chunk back to `secret`;
  - message/chunk metadata persisted.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).

Remaining:

- Self-device fan-out and retry are implemented in code but the current test
  exercises the primary recipient path only.
- No UI, thumbnails, AV, atomic/resume upload, upload pacing, or Android↔iOS
  attachment E2E.
- The 60-upload cap and 4 MiB limit are client checks; no server-side atomic
  multi-envelope semantics.
