# Local contact block evidence — 2026-12-31

Local-only block: a blocked account's new envelopes are dropped and acked
without decrypting, persisting, or generating messages. No server
request is made and no server-side block list exists.

## Android

- `LocalContacts`:
  - encrypted SQLCipher table `local_blocks(account_id, blocked_at)`;
  - `block`, `unblock`, `isBlocked`, `blockedAccountIds`;
  - contact deletion clears the block.
- DB schema raised to **v6** with a data-preserving v1→v6 migration.
- `ChatTransport.receive`:
  - after sender header/device identity validation, if the account is blocked
    and not the local account, the envelope is acknowledged and skipped before
    decryption/persistence;
  - no message/receipt/peer is returned.
- `ChatBackend` exposes block state and set/unset; `TesseraCore` wires the
  callback to `LocalContacts.isBlocked`.
- `ChatViewModel`:
  - exposes `blocked` state;
  - `setBlocked` persists and refreshes;
  - blocks `sendMessage`/`sendAttachment` and skips read receipts for blocked
    contacts.
- `ChatThreadScreen`: Block/Unblock action; red local-block notice; composer,
  attachment picker and send disabled while blocked.
- Test `blockContactPersistsAndDisablesSending` against the fake backend.
- Local build: `:app:testDebugUnitTest :app:assembleDebug` succeeded;
  `:app` 28 tests, 4 files, 0 failures.
- `:core:connectedDebugAndroidTest` on `Medium_Phone_API_37.0` AVD:
  **9 tests, 0 failures**, including the block table test and schema v6.
- `:core:compileDebugAndroidTestKotlin :app:compileDebugAndroidTestKotlin`
  succeeded.

## iOS

- `LocalContacts` creates `local_blocks`, exposes block/unblock/isBlocked/
  blockedAccountIDs; contact removal clears the block.
- `ChatTransport.receive` drops and acks blocked senders before decryption.
- `TesseraClient.makeChat` wires the block callback.
- `AppModel` publishes `blockedAccounts`; `setBlocked` persists; sendText and
  sendAttachment reject blocked contacts.
- `ChatView` menu: Block/Unblock contact; red notice; composer and attachment
  disabled while blocked.
- Not built or tested locally: no Xcode/Swift in this environment.

## Limitations

- Block is local-only. The server still receives opaque envelopes until the
  client acks; the peer is not notified and can still send.
- Generic push notifications can still arrive before the sender is known;
  content is never in the push payload, but the wake itself is visible.
- Unblocking does not restore messages dropped while blocked.
- There is no report/moderation channel; the server cannot read content.
- Android blocked-envelope transport path is covered by
  `ChatTransportTest.blockedSenderIsAckedAndDroppedBeforeDecryption`
  (ack/drop/no messages/no peers). The SQLCipher block table is covered by the
  instrumentation test `localBlocksPersistAndAreClearedWithContact`, observed
  passing on API 37.
- iOS block is unverified.
- No signed app, MLS, contact discovery, production APNs/FCM/attestation,
  external audit.
