# Android remote attachments — 2027-01-01

Added remote attachment transport:

- SQLCipher schema v8:
  - `local_attachment_copies.target_remote_address`;
  - v7 → v8 migration.
- `LocalAttachmentCopy` now stores the remote address so retry can reconstruct
  a remote target.
- `ChatTransport.sendAttachment` no longer rejects remote recipients:
  - remote targets use the same Signal session and attachment encryption;
  - each chunk goes through `sendRemoteEnvelope`;
  - self-device sync copies still travel through the local relay and carry the
    remote conversation via the sync frame.
- `ChatTransport.retryAttachment` reconstructs remote targets from the stored
  copy.
- Remote attachment UI button is restored; attachments no longer show the
  "not supported" placeholder.
- Test: remote attachment send through fake federation; existing local
  attachment tests remain green.

Validation:

- Android core: **83 passed**, app: **38 passed**;
- `:core:testDebugUnitTest`, `:app:testDebugUnitTest` pass;
- instrumentation APKs compile;
- server remains **99 passed, 2 skipped (101)**.

Still open:

- No two-transport remote receive/attachment test.
- No live two-server test.
- Remote safety-number UX, peer response signing, separate federation key and
  Android Key Attestation remain.
