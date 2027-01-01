# Remote two-transport delivery test — 2027-01-01

Added a core test with two `ChatTransport` instances and a shared fake relay:

- Alice sends a remote envelope through fake federation;
- Bob has no local device-directory entry for Alice;
- Bob resolves Alice through a remote device-identity lookup;
- Signal decryption and header/identity validation succeed;
- the received peer uses `alice@org-a.example` as remote address and namespaced
  account/conversation key.

This closes the previous gap where remote receive/identity was implemented but
only locally compiled.

Validation:

- Android core: **84 passed**, app: **38 passed**;
- server: **99 passed, 2 skipped (101)**.

Still open:

- No remote attachment receive two-transport test (send path is covered).
- No live two-server test.
- No remote safety-number UX.
- No receipts forwarding, peer-signed federation responses, separate
  federation key or Android Key Attestation.
