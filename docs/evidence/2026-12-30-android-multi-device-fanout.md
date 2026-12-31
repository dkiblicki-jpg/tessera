# Android text-message multi-device fan-out evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest --no-daemon
.\gradlew.bat :core:assembleDebugAndroidTest --no-daemon --offline
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-instrumentation.ps1 -Offline
cd ..\server
pnpm vitest run test/identity.test.ts test/identity-http.test.ts
```

Result:

- Android core: **73 JVM tests, 11 files, 0 failures**;
- Android app: **19 JVM tests, 3 files, 0 failures**;
- server identity: **21 tests, 0 failures** (full server suite remains 59);
- instrumentation: **7 tests, 0 failures**, SQLCipher schema **v5**.

Implemented:

- Server `GET /v1/devices/resolve?routing_id=...` now also returns `devices`:
  every active device of the recipient account (`device_uuid`, `routing_id`,
  `signal_device_id`) alongside the primary prekey bundle. Only the primary
  bundle consumes an OTK; additional devices are fetched individually when
  their Signal session is first established.
- `ChatPeer` carries `otherDevices`; `ChatTransport.resolveContact` maps the
  resolved active devices (excluding the primary).
- Android auth client parses `devices`; unit assertion covers primary + second
  device metadata and signal device ids.
- `ChatTransport.sendMessage` encrypts/uploads one Signal envelope per recipient
  device; all share the same plaintext and sent time. The sender stores one
  local message, keyed by the primary envelope id.
- Contact book schema **v5**: `local_contacts.other_devices` stores the active
  device list as JSON inside SQLCipher; `upsert` keeps the previous list when an
  incoming peer has no other-device metadata.
- Android instrumentation verifies v1→v5 migration preserves messages and adds
  the new contact/attachment-copy columns.
- Unit test `messageFansOutToAllActiveRecipientDevices`: Alice sends one message
  to Bob primary + Bob second device; each device receives exactly one message
  and the relay has one envelope per routing id.
- Self-device text sync: `ChatTransport.sendMessage` also uploads an E2EE
  `SyncFrame` to the user's other active devices (from `/v1/devices`, now with
  `signal_device_id`); the receiving self device stores an outgoing copy in the
  correct conversation and exposes the conversation peer to the app.
  `AuthViewModel`/`ChatViewModel` tests cover own-device metadata and peer
  upsert.

Limitations:

- Attachment recipient fan-out, self-device attachment sync and per-device
  retry are implemented with a separate file key/AAD per device (DEV-020).
- Self-device sync covers text and attachments; delivery/read receipts are
  best-effort and fan out to sender devices only when the recipient has the
  sender's device metadata; a transactional sync remains absent (DEV-021).
- Receipts are best-effort and not stored server-side; a partial upload to one
  recipient device is not transactional across devices.
- Real two-device runtime/E2E and physical devices are not verified.
