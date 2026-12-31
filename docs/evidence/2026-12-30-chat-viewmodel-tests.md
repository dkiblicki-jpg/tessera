# ChatViewModel unit-test evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug --no-daemon --offline
```

Result:

- Android core: **73 JVM tests, 11 files, 0 failures**;
- Android app: **19 JVM tests, 3 files, 0 failures** (6 ChatViewModel tests; current count includes later auth/push/attachment tests);
- debug APK assembled.

Refactor:

- `ChatViewModel` no longer depends on `TesseraAuthClient`, `AuthConfig`,
  `DeviceProvisioner`, `TesseraCore`, `ChatTransport` or `RelayWakeClient`.
- It depends on `ChatBackendFactory` / `ChatBackend`, a narrow surface for
  local SQLCipher contacts/history, libsignal transport, prekey replenishment,
  safety-number verification and wake. The production implementation is
  `AndroidChatBackendFactory` / `AndroidChatBackend`; the wake client is still
  DPoP-authenticated `/v1/relay/ws`, and wake only triggers `refresh()`.
- Device identity lookup, account/device binding and prekey refresh stay in the
  production backend; test fakes do not simulate crypto.

ChatViewModel tests cover:

- selecting a contact and receiving a message, safety number, and key-change
  notice;
- adding a contact by routing id with a resolved peer;
- sending twice and verifying the resolved peer is used then pending-peer state
  is dropped;
- marking a safety number verified and renaming a contact;
- mapping a 401 auth error to a stable UI message;
- clearing selection and reset stopping the backend.

Not verified:

- Android chat UI runtime/E2E, real server WebSocket wake, physical-device
  passkey/HTTPS pin flow;
- the production `AndroidChatBackend` against a real server (its transport and
  device-identity paths were previously tested at core level, not the new
  factory wiring);
- attachments, push, multi-device fan-out, groups/MLS.
