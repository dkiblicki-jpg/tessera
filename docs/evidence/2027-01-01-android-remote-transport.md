# Android ChatTransport remote path — 2027-01-01

Added the remote path to the core chat transport:

- `ChatPeer.remoteAddress` and namespaced `signalAccountId`/`conversationKey`.
- `EnvelopeFrame.senderAddress` (optional, validated as `localpart@domain`).
- `RemoteFederationTransport` interface; `TesseraAuthClient` implements it.
- `ChatTransport.resolveRemoteContact(address)` maps remote devices and bundles.
- Remote text/receipt sends:
  - Signal session name uses the remote address;
  - envelope carries the sender address;
  - ciphertext is submitted through `sendRemoteEnvelope` instead of the local
    relay.
- Remote receive:
  - if a local device identity is absent and the frame has a sender address,
    identity is resolved through the home federation API;
  - conversation keys use the remote address;
  - incoming history and receipt validation use the namespaced conversation.
- Self-device sync frames now carry `remote_address`.
- `ChatBackend` obtains the local address and passes it with the remote
  transport.
- Remote attachments are explicitly rejected until the attachment-copy/retry
  model stores remote addresses.
- Tests: remote contact mapping, remote send with sender address, and codec
  round-trip/validation.

Validation:

- Android core: **82 passed**, app: **38 passed**;
- `:core:testDebugUnitTest` and `:app:testDebugUnitTest` pass;
- server remains **99 passed, 2 skipped (101)**.

Still open:

- No remote-contact storage/UI; `ChatTransport.resolveRemoteContact` is not
  invoked from the app yet.
- Remote receive identity is not tested end-to-end in ChatTransport.
- Remote attachments, receipts at server boundary, remote contact safety UI,
  peer-signed responses, separate federation key and live two-server test.
