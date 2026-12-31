# Backup passkey evidence — 2026-12-31

Users can now add a second (or further) passkey without replacing the existing
one, reducing the single-authenticator availability risk. Passkey recovery
still replaces all old authenticators; this flow is additive.

## Server

- Step-up action `passkey.add` added to the allowlist.
- `IdentityService.beginAddPasskey`:
  - verifies the active device and the one-time `passkey.add` step-up token;
  - requires passkey + TOTP via step-up;
  - excludes existing credentials and caps the account at 10 passkeys;
  - stores a one-time `passkey_register` challenge with `{addPasskey: true}`.
- `IdentityService.completeAddPasskey`:
  - requires active device + matching account/challenge;
  - verifies the WebAuthn registration response;
  - rejects duplicate credential ids and a race past the 10-credential cap;
  - inserts the new credential without deleting existing ones;
  - consumes the challenge and audits `account.passkey.add`.
- Routes:
  - `POST /v1/account/passkeys/begin` (step-up token);
  - `POST /v1/account/passkeys/complete` (WebAuthn response).
- Test: `adds a backup passkey after passkey.add step-up without replacing the old one`.
  - asserts both credentials exist and the challenge cannot be reused.

## Android

- `TesseraAuthClient.beginAddPasskey` / `completeAddPasskey`.
- `AuthGateway`/`RealAuthGateway`.
- `AuthViewModel` `passkey.add` step-up branch: begin → Credential Manager create
  → complete; notice "Backup passkey added."
- Account UI: **Add backup passkey**.
- Test `addsBackupPasskeyAfterStepUp`.
- `:core` 74, `:app` 32 tests; `assembleDebug` — BUILD SUCCESSFUL.

## iOS

- `TesseraAuthClient.beginAddPasskey` / `completeAddPasskey`.
- `AddPasskeySheet`: TOTP → step-up assertion → begin → PasskeyCeremony
  registration → complete.
- Settings: **Add backup passkey**.
- AuthClient tests for begin and complete.
- Not built/tested locally: no Xcode/Swift.

## Counts

- Server: **70 passed, 2 skipped (72)**; `pnpm typecheck` OK.
- Android: 74 core + **32 app** unit; 10 core instrumentation observed.
- iOS core: **47** written; app: 6; unverified.

## Limitations

- Adds a backup passkey; it does not yet list/remove individual passkeys.
- The new passkey is not tested with a real platform authenticator or real
  WebAuthn attestation/UV; Apple/Google live passkey ceremonies are unobserved.
- Step-up consumes the token at begin; if the user cancels the authenticator
  prompt, they must repeat step-up.
- The step-up token is bound to the existing passkey + TOTP; an attacker with
  the current access token but neither factor cannot add a passkey.
- iOS flow is uncompiled.
- Passkey list/remove UI is now provided (see
  [passkey management](2026-12-31-passkey-management.md)); per-passkey labels
  remain index-based.
