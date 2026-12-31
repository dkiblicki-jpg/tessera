# Android chat-core transport evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest --no-daemon --offline --console=plain
```

Result: **73 core JVM tests, 11 test files, 0 failures**.

New coverage:

- `TesseraAuthClient`:
  - `GET /v1/devices/{uuid}/bundle` and
    `GET /v1/devices/resolve?routing_id=...` parse public bundles;
  - `POST /v1/devices/{uuid}/keys` sends only public prekeys;
  - `GET /v1/devices/{uuid}/identity` parses the account/device/identity
    card;
  - passkey login parses `suggested_signal_device_id`.
- `SignalSessionManager`:
  - converts the server's snake_case public bundle into libsignal
    `PreKeyBundle` and establishes a PQXDH session;
  - establishes a session when the server has no one-time prekey left
    (`one_time_prekey: null`);
  - generates and stores 1..100 one-time prekeys for upload.
- `RelayClient`:
  - on HTTP 401 with a `RefreshingAccessTokenProvider`, rotates the access
    token, re-signs a new DPoP proof with the new `ath`, and retries exactly
    once;
  - tests verify the first and retried requests use different DPoP-bound
    tokens.
- `TesseraCore` accepts a caller-supplied `AccessTokenProvider` for the relay
  client, so the app can share the same `TesseraAuthClient` refresh mutex.
- `EnvelopeCodec`: strict v1 frame encoding/decoding, invalid version/kind,
  sender UUID/routing/signal-id and ciphertext-type validation.
- `ChatTransport`:
  - manual `resolveContact`, first-message prekey session, send/receive/reply
    over an in-memory relay;
  - sender header authentication against the device identity directory;
  - forged sender account is rejected and the envelope is not acked;
  - local history uses envelope id idempotently;
  - safety numbers match on both devices and can be marked verified.
- `RelayWakeClient`:
  - DPoP-authenticated WebSocket `/v1/relay/ws` over the pinned TLS client;
  - sends `Authorization: DPoP` + proof, handles only connected/wake and
    invokes the pull trigger on wake.
- `TesseraCore.newChatTransport` wires the directory, relay, SQLCipher history
  and local addresses; `newWakeClient` wires the wake client.

Not verified:

- real server-to-Android prekey/bundle/identity, WebSocket wake and envelope
  round trip;
- app prekey replenishment policy against a real server;
- chat UI runtime/contact book E2E; attachments, receipt/ack UX;
- group/MLS;
- physical device and real MITM/pin validation.
