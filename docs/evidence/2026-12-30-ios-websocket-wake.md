# iOS WebSocket wake evidence — 2026-12-30

Added `RelayWakeClient`:

- connects to `wss://<relay>/v1/relay/ws` using the same pinned
  `URLSession`/DPoP key as `RelayClient`;
- authenticates with `Authorization: DPoP <access token>` and a DPoP proof
  whose `htu` is the HTTPS URL (the Android client does the same; the WebSocket
  scheme is only used for the network request);
- accepts only `{"type":"connected"}` / `{"type":"wake"}`; `wake` invokes the
  callback, content never arrives on the socket;
- reconnects with 1..60 s exponential backoff and fetches a fresh token/DPoP
  proof for each attempt;
- `RelayClient.makeWakeClient(onWake:onError:)` wires the existing session,
  DPoP key and refresh-capable token provider.

Tests:

- `RelayWakeClientTests` verifies connected/wake/unknown/malformed frames and
  that extra content fields do not change the frame type.
- iOS total: **40 tests in 13 files** (written, not run locally; no Xcode).

Limitations:

- No actual WebSocket integration test against a server (URLSessionWebSocketTask
  and the pinned delegate path are not exercised by the unit stub).
- No app lifecycle integration (foreground/background, suspend/resume),
  no `onWake` pull wiring in a UI, no foreground notification.
- The app target continues to rely on pull/push; the wake socket is best-effort.
