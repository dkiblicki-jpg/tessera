# Android 1:1 chat UI and schema evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug --no-daemon --offline --console=plain
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-instrumentation.ps1 -Offline
```

Result:

- `:core`: **73 JVM tests, 11 files, 0 failures**;
- `:app`: **19 JVM tests, 3 files, 0 failures**; debug APK assembled;
- core instrumentation on API 37 emulator: **7 tests, 0 failures**; app Compose
  UI instrumentation is covered separately (API≤35 gate).

New in this slice:

- At the time of this run `TesseraDatabase` schema **v2** had `local_contacts`
  and data-preserving v1→v2 upgrade. Current schema is **v5** with attachment
  key/owner/sha256, contact `other_devices` and per-device attachment copies; see
  [attachments evidence](2026-12-30-android-attachments.md)
  and [instrumentation evidence](2026-12-30-android-instrumentation.md).
- `LocalContacts`: encrypted local routing/device/name mapping; no phone/name
  upload.
- `LocalHistory.listConversations`: retained-window chat list; duplicate
  envelope redelivery is idempotent by primary key.
- `ChatViewModel` + `ChatScreens`:
  - Chats/Account tabs;
  - add contact by routing id and optional local name;
  - chat list and thread;
  - send/receive/refresh using `ChatTransport`;
  - safety-number card with mark-verified action;
  - foreground polling (20s list / 15s thread) as fallback when WS wake is
    unavailable; `RelayWakeClient` triggers pull on wake.
- `SessionPreferences` caches server device UUID/routing id; `ChatViewModel`
  obtains them from `GET /v1/devices` when absent.
- `TesseraCore` exposes local account/device ids without leaking libsignal
  types into the app module.

Not verified:

- chat UI runtime or real server E2E;
- ChatViewModel unit tests;
- passkey/Credential Manager/HTTPS pins/backend auth;
- attachments, receipts/read state, safety-number UI, push/WebSocket;
- multi-device fan-out per contact;
- groups/MLS;
- physical device and store signing.
