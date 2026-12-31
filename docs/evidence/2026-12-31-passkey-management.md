# Passkey list/remove evidence — 2026-12-31

Adds the remaining passkey management surface: list own passkeys and remove a
non-last passkey. The last passkey cannot be removed because passkey + TOTP are
both mandatory.

## Server

- `GET /v1/account/passkeys` returns metadata only:
  `id` (DB UUID), `created_at`, `last_used_at`, `backed_up`, `device_type`,
  `transports`; no credential id/public key.
- `DELETE /v1/account/passkeys/:id` with `{step_up_token}`.
- `IdentityService.listPasskeys` / `removePasskey`:
  - remove verifies active device + one-time `passkey.remove` step-up;
  - ownership check by account;
  - rejects the last credential with `last_passkey`;
  - deletes one credential and audits `account.passkey.remove`.
- Step-up allowlist now includes `passkey.remove`.
- Tests:
  - `refuses to remove the last passkey`;
  - `lists and removes a backup passkey after passkey.remove step-up`.
- Server: **72 passed, 2 skipped (74)**; `pnpm typecheck` OK.

## Android

- `PasskeyView` model + `TesseraAuthClient.listPasskeys` / `removePasskey`.
- `AuthGateway`/`RealAuthGateway`.
- `HomeUiState.passkeys`; `refreshDevices` loads both devices and passkeys.
- Step-up branch `"passkey.remove"`.
- Account UI lists passkeys (created/last used); Remove shown only when >1.
- Test `removesPasskeyAfterStepUp`.
- Also fixed stale step-up state: after a successful step-up the UI now
  re-fetches devices and passkeys instead of calling the busy-guarded
  `refreshDevices()` from inside the running operation.
- `:core` 74, `:app` 33 tests; `assembleDebug` — BUILD SUCCESSFUL.

## iOS

- `PasskeyView` model + `listPasskeys`/`removePasskey` client methods.
- `AppModel.passkeys` loaded in `reload()`.
- Settings lists passkeys; Remove opens `RemovePasskeySheet`
  (TOTP → step-up assertion → remove → reload).
- Remove is hidden for the last passkey.
- AuthClient tests for list and remove.
- Not built/tested locally: no Xcode/Swift.

## Counts

- Server: 72 passed, 2 skipped (74).
- Android: 74 core + 33 app unit; 10 core instrumentation observed.
- iOS core: 49 written; app: 6; unverified.

## Limitations

- No passkey-label editing; labels are index-based.
- Credential listing exposes only metadata; no credential id/public key.
- Removal requires step-up; a removed credential cannot be restored except by
  enrolling it again.
- iOS passkey list/remove is uncompiled; no real platform authenticator was
  exercised.
- No server-side optimistic concurrency on the 10-credential cap; the
  duplicate/count checks are inside a transaction but concurrent adds can
  still race past the cap by one in a pathological case; duplicate credential
  ids are protected by the unique index.
