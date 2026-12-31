# iOS attachment cipher alignment evidence — 2026-12-30

Problem:

- The earlier iOS `AttachmentCipher` used a string AAD
  `tessera.attachment.v1|<fileID>|<index>|<total>` and a chunk layout without
  the version byte. The Android/spec format uses a binary AAD over
  `fileId`, recipient device, chunk count and index, and
  `version || nonce || ciphertext+tag`. The two platforms could not decrypt
  each other's attachments.

Change:

- `AttachmentManifest` now follows the Android/spec fields
  (`fileId`, `key`, `sha256`, `plaintextSize`, `chunkCount`, `chunkSize`,
  `recipientDevice`, `fileName`, `mimeType`).
- `AttachmentCipher.encrypt` takes the recipient device UUID; the AAD owner is
  its UTF-8 bytes.
- Chunk: `version(1) || nonce(12) || AES-256-GCM ciphertext+tag`.
- AAD:
  `"tessera.attachment.v1" || u32(fileIdLen) || fileId ||
   u32(ownerLen) || owner || u32(chunkCount) || u32(index)`.
- Max file size 25 MiB; transport remains capped separately.

Cross-platform vector:

- Generated with Node.js AES-256-GCM using the same binary AAD.
- key `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`;
- fileId `EBESExQVFhcYGRobHB0eHw`;
- owner `device-1`;
- plaintext `hello-attachment`;
- chunk `AaChoqOkpaanqKmqq459EEEq5mPLFgTku2ofrqpFwYC4CPjIqmpQAj6aGc1d`;
- SHA-256 `39jaY5caVMm8p11bskGEnnc3tXXSR7Fo0oxH1iaX3KQ`.
- iOS `AttachmentCipherTests.testCrossPlatformVectorDecrypts` decrypts this
  vector and checks the plaintext.

Status:

- Swift/Argon2/attachment tests are written but **not run** locally (no
  Xcode/Swift); the macOS CI job result is still unobserved.
- iOS attachment frame send/receive, local attachment DB, retry and UI remain
  absent; `ChatTransport` intentionally rejects attachment frames (DEV-016).
- This closes the cipher/AAD interop gap, not the iOS attachment feature.
