# Passkey labels evidence — 2026-12-31

Adds encrypted user-facing labels so multiple passkeys can be distinguished
without exposing credential IDs or public keys.

## Server

- Migration `006_passkey_labels.sql`: nullable `label_enc`/`label_key_id` on
  `webauthn_credentials`.
- `PATCH /v1/account/passkeys/:id` with `{label}` (1..64 characters).
- `IdentityService.renamePasskey`:
  - active device + account ownership;
  - KMS field encryption with AAD
    `passkey-label:<accountId>:<passkeyId>`;
  - audit `account.passkey.rename`;
  - no step-up (non-security metadata, consistent with device rename).
- `listPasskeys` decrypts labels and falls back to `null` on decrypt failure.
- Test `renames a passkey label with encrypted metadata` verifies returned label
  and that the stored ciphertext does not contain plaintext.
- Server: **73 passed, 2 skipped (75)**; `pnpm typecheck` OK.

## Android

- `PasskeyView.label`.
- `TesseraAuthClient.renamePasskey(id, label)`.
- `AuthGateway`/`RealAuthGateway`.
- `AuthViewModel.renamePasskey` validates, renames, refreshes passkeys.
- Account UI shows label (fallback "Passkey N") and a Rename dialog.
- Test `renamesPasskey`.
- `:core` 74, `:app` 34 tests; `assembleDebug` — BUILD SUCCESSFUL.

## iOS

- `PasskeyView.label`.
- `TesseraAuthClient.renamePasskey`.
- `AppModel.renamePasskey` validates and reloads.
- Settings passkey rows show labels with a Rename alert.
- AuthClient list test includes label; rename test added.
- Not built/tested locally: no Xcode/Swift.

## Counts

- Server: 73 passed, 2 skipped (75).
- Android: 74 core + 34 app unit; 10 core instrumentation observed.
- iOS core: 50 written; app: 6; unverified.

## Limitations

- No label clearing once set; labels are 1..64 characters.
- Labels are visible to all account devices; they are KMS-encrypted at rest but
  not end-to-end encrypted.
- Labels are not included in step-up or audit binding; they are display-only.
- iOS label UI is uncompiled.
- Migration 006 must be applied by `scripts/migrate.ts` in deployed environments.
