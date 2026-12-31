# Android delivery/read receipts evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest --no-daemon
.\gradlew.bat :app:assembleDebug :app:bundleRelease --no-daemon
```

Result:

- Android core: **73 JVM tests, 11 files, 0 failures**;
- Android app: **19 JVM tests, 3 files, 0 failures**;
- instrumentation: **7 tests** (schema v5, unchanged by receipts);
- R8 release AAB built.

Implemented:

- E2EE `ReceiptFrame` (`__TESSERA_RECEIPT_V1__`) with `message_id` and
  `state=delivered|read`.
- `ChatTransport.sendReceipt(peer, messageId, state)`:
  - sends to the conversation peer and its active devices;
  - updates the local incoming message status.
- `ChatTransport.receive`:
  - accepts a receipt only from the conversation peer;
  - updates only an outgoing local message in that conversation;
  - status is monotonic: `read` is not downgraded by `delivered`.
- `ChatViewModel`:
  - sends a delivery receipt for newly received incoming messages;
  - sends read receipts for selected-conversation incoming messages not yet read;
  - receipt failures are best-effort and retried on a later refresh.
- Tests:
  - core `deliveryAndReadReceiptsUpdateSenderMessageStatus` verifies
    `sent → delivered → read`;
  - app `refreshShowsTheSelectedThreadAndKeyChangeNotice` asserts delivered
    and read receipts were sent.

Limitations:

- Receipts are best-effort and never stored server-side.
- Fan-out to the sender's other devices requires the recipient to have the
  sender's active device metadata; an unknown sender may receive only the
  primary-device receipt (DEV-021).
- No group read state and no physical-device/E2E verification.
