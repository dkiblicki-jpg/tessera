# TOTP reset evidence — 2026-12-31

Users can replace their TOTP secret after confirming the current factor with
passkey + current TOTP, then proving possession of the new secret with a new
code.

## Server

- `POST /v1/account/totp/reset`:
  - body: `{ "secret_base32": "...", "code": "123456", "step_up_token": "..." }`;
  - returns `{ "confirmed": true }`.
- `IdentityService.resetTotp`:
  - requires an active device;
  - verifies step-up JWT bound to `totp.reset` and account/device;
  - validates the new base32 secret;
  - verifies the supplied code against the new secret (single-use step
    window, no prior step);
  - encrypts the new secret with KMS field encryption and replaces the old
    row atomically;
  - consumes the step-up grant once;
  - writes audit `account.totp.reset`.
- Test `resets TOTP only after totp.reset step-up and confirms the new secret`:
  - checks the stored encrypted secret decrypts to the new value;
  - checks it differs from the old secret;
  - checks the same step-up token cannot be reused.

Local result:

```text
pnpm test -- identity.test.ts
Tests 23 passed (23)
```

## Android

- `TesseraAuthClient.resetTotp(secret, code, stepUpToken)`.
- `AuthGateway` / `RealAuthGateway`.
- `AuthViewModel`:
  - step-up action `totp.reset` generates a new secret locally;
  - `TotpResetPrompt` holds secret/uri/step-up token in memory;
  - `confirmTotpReset(code)` calls the endpoint and clears the prompt.
- `AccountContent`: “Reset authenticator (TOTP)” → confirmation dialog.
- `TotpResetDialog`: QR, secret text, new-code field, confirm/cancel.
- Test `resetsTotpOnlyAfterStepUpAndPromptsForNewCode`.
- Local build: `:app:testDebugUnitTest :app:assembleDebug` succeeded;
  `:app` 27 tests, 4 files, 0 failures.

## iOS

- `TesseraAuthClient.resetTotp(secretBase32:code:stepUpToken:)`.
- `ResetTotpSheet`: passkey + current TOTP step-up, local secret generation,
  QR/URI/secret display, new-code confirmation.
- `SettingsView` → Sessions → “Reset authenticator (TOTP)”.
- Not built or tested locally: no Xcode/Swift in this environment.

## Limitations

- If the app is killed after a successful reset, the new secret is lost unless
  the user already added it to the authenticator; there is no server-side
  secret escrow. The new code must be accepted before replacement, but the user
  may still fail to save the secret.
- The step-up token is in memory only and expires; a stale prompt fails closed.
- HTTP route is covered by `identity-http.test.ts`, including an invalid new
  code that leaves the reset grant reusable, step-up reuse rejection, missing
  step-up token, malformed secret and malformed code bodies.
- iOS reset is unverified.
- No signed app, external audit, or production KMS credential E2E.
