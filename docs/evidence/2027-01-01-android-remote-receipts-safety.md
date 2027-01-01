# Remote receipts and safety numbers — 2027-01-01

Added/verified the remote receipt and safety-number path in the two-transport
core test:

- Bob sends a delivery receipt back to Alice over the remote federation path;
- Alice receives it, validates the remote sender identity, decrypts it, and
  updates the outgoing message status;
- safety-number computation for remote peers now uses qualified local/remote
  addresses (instead of the local UUID), so both sides compute the same
  fingerprint;
- `SignalSessionManager.safetyNumber` accepts an explicit local address for
  remote conversations;
- test verifies identical safety numbers before/after remote messaging.

Validation:

- Android core: **84 passed**, app: **38 passed**;
- server: **101 passed, 2 skipped (103)**.

Still open:

- No live TLS two-server test.
- No Android Key Attestation.
- No admin backup/restore/key rotation UI.
- The remote chat screen now shows an explicit remote-organization warning and
  asks for out-of-band safety-number verification; remove-contact copy mentions
  remote addresses.
