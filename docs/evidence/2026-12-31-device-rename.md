# Device rename evidence — 2026-12-31

Users can now rename their own devices so a multi-device list is usable for
recognizing/revoking the right session.

## Server

- `PATCH /v1/devices/:id` with `{ "name": "..." }`.
- `IdentityService.renameDevice`:
  - requires an active device and account ownership of the target;
  - trims/validates the name to 1..64 characters;
  - encrypts the name with KMS field encryption and AAD
    `device-name:<accountId>:<deviceId>`;
  - updates `device_name_enc`/`device_name_key_id`;
  - writes audit `device.rename`.
- No step-up is required because this is non-security metadata; the current
  access token is still DPoP/device authenticated.
- Service test verifies the returned name and that the stored ciphertext does
  not contain plaintext.

## Android

- `TesseraAuthClient.renameDevice(id, name)`.
- `AuthGateway` / `RealAuthGateway`.
- `AuthViewModel.renameDevice` validates, calls the API, refreshes devices.
- Device rows: **Rename** action and dialog.
- Test `renameDeviceUpdatesTheDeviceList`.
- `:core` 74, `:app` 31 tests; `assembleDebug` — BUILD SUCCESSFUL.

## iOS

- `TesseraAuthClient.renameDevice(id:name:)`.
- `AppModel.renameDevice` validates/refreshes.
- Settings device rows: **Rename** action and alert.
- AuthClient test verifies PATCH path, DPoP authorization and body.
- Not built/tested locally: no Xcode/Swift.

## iOS tests

- Core test count is now 45 (previous 44); app tests remain 6.
- iOS AuthClient tests are written but not executed (no Xcode).

## Limitations

- Rename is account metadata, not end-to-end content encryption.
- Server-side name encryption is KMS field encryption; KMS/HSM credentials were
  not live-tested.
- Rename of a revoked device is not exposed in UI; server allows ownership
  match but the UI filters revoked rows.
- iOS device rename is unverified.
- No step-up for rename; an attacker with an active access token could rename
  a device until access expiry (2 min) unless revoked.
