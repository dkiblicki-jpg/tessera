# Android remote-contact storage and UI — 2027-01-01

Added remote contacts to the Android app:

- local SQLCipher schema v7:
  - `local_contacts.remote_address`;
  - migration from v6;
  - remote contacts keyed by `localpart@domain` (namespaced account id).
- `LocalContact` / `LocalContacts`:
  - store and load remote address;
  - `toPeer()` carries `remoteAddress`;
  - local contacts remain unchanged.
- `ChatPeer` remote contacts use the qualified address as `accountId` and
  `signalAccountId`; remote conversations are namespaced.
- `ChatBackend.resolveRemoteContact(address)` added; `AndroidChatBackend`
  calls `ChatTransport.resolveRemoteContact`.
- `ChatViewModel.addRemoteContact`.
- Add-contact dialog accepts either a local routing id/QR or a remote address;
  the contact detail shows the remote address and hides attachments until remote
  attachments are implemented.
- `ChatBackend` obtains the local address and passes the remote transport.
- Remote sender identity lookup on receive and remote send were previously
  added; this slice makes remote contacts reachable from the UI.

Validation:

- Android core: **82 passed**, app: **38 passed**;
- `:core:testDebugUnitTest`, `:app:testDebugUnitTest` and
  `:app:compileDebugKotlin` succeed;
- instrumentation schema assertion updated to v7; instrumentation tests were
  not run in this environment.

Still open:

- Remote attachments were unsupported at this slice; a later slice added them
  (see `2027-01-01-android-remote-attachments.md`).
- Remote receive/identity path not covered by a two-transport test.
- No remote safety-number UX; same safety-number UI is used once a session is
  established.
- No receipts/federation response signing/separate federation key.
- No live two-server test.
