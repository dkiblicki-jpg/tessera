# Android attachments evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug --no-daemon
.\gradlew.bat :core:assembleDebugAndroidTest --no-daemon --offline
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-instrumentation.ps1 -Offline
```

Result:

- Android core: **73 JVM tests, 11 files, 0 failures**;
- Android app: **19 JVM tests, 3 files, 0 failures**;
- core instrumentation: **7 tests, 0 failures** on API 37 emulator;
- debug APK and SQLCipher schema v5 build.

Implemented:

- `AttachmentCipher` (already present) encrypts a file with a fresh AES-256-GCM
  key and 256 KiB chunks; AAD binds file id, recipient device, index and count.
- `AttachmentCodec` carries chunk metadata/key/digest inside a Signal message
  with strict version, UUID, size, chunk-count, filename and MIME validation.
- `ChatTransport.sendAttachment`:
  - max **4 MiB** and **16 chunks per device**, and **60 chunk uploads per
    send** (relay envelope/rate constraints; no pacing across windows);
  - encrypts chunks separately for every active recipient device and own
    device (own file key/AAD/file id), stores the primary copy as
    message/attachment/chunks and every target in `local_attachment_copies`
    (`sending`), sends chunks through the opaque relay and only then updates
    status to `sent`;
  - a failed upload leaves the local `sending` record + all copies;
    `retryAttachment` re-sends every recipient and self-sync copy idempotently;
  - own active devices receive a separate copy with `sync_conversation`; the
    receiving self device stores it as an outgoing conversation attachment,
    only when the authenticated sender is the same account.
- `ChatTransport.receive`:
  - parses only the attachment prefix, verifies the recipient device, stores
    idempotent message/attachment/chunk rows and acks.
- `LocalHistory`: schema v3 adds `file_key`, `owner_device`, `sha256`; attachment
  and chunk inserts are idempotent; current schema v5 adds contact
  `other_devices` and `local_attachment_copies`; v1→v5 migration is
  data-preserving.
- Android UI:
  - SAF file picker (4 MiB cap), attachment send;
  - "Save" uses `CreateDocument` and decrypts only after all chunks are present;
  - attachment metadata and plaintext never go to server or notification.
- Unit test: 600 KiB round trip through Signal with three chunks; both sender
  and receiver decrypt; local attachment/chunk rows are present.
- Unit test: retry reuploads chunks and receiver stores one message and two
  chunks with no duplicate rows.
- Unit test: attachment fan-out to two recipient devices encrypts independent
  copies; both devices and the sender decrypt the same plaintext.
- Unit test: attachment self-sync to the user's other device stores an outgoing
  copy in the recipient conversation; both devices decrypt their own copy.
- Unit test: retry re-uploads the primary, another recipient device and the
  self-sync copy; all three devices decrypt the same plaintext.

Not verified:

- Android runtime/E2E through a real server, current app UI and SAF flows;
- resumable/atomic chunk upload, thumbnails,
  AV scanning (DEV-020);
- large files >4 MiB; a relay failure between chunks can leave a partial
  attachment on the recipient until the sender taps Retry. The sender now keeps
  a local `sending` row and idempotent retry, but delivery is not atomic across
  chunks.
