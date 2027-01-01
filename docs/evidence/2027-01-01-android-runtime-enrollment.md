# Android runtime server enrollment and invite registration — 2027-01-01

Added:

- `ServerConfig` / `ServerConfigStore` (`android/app/.../ServerConfig.kt`):
  - stores per-organization base URL, organization name and exactly two SPKI pins;
  - validates HTTPS URL and `sha256/` pins;
  - `TesseraApplication` now loads this runtime config instead of relying on
    `BuildConfig.AUTH_BASE_URL`;
  - missing/invalid config opens `ServerEnrollmentScreen` (URL, org name, two
    pins); Connect rebuilds the dependency graph.
- `AppDependencies.create(context, config)`:
  - uses the runtime config;
  - Play Integrity is used only if a non-zero project number is configured;
    on-prem config uses the no-op attestation provider.
- Invite registration:
  - `TesseraAuthClient.redeemInvite` + core test;
  - `AuthGateway.redeemInvite`;
  - registration now starts with an invite code, then passkey → TOTP → recovery
    → device; the SMS registration step is removed from the UI.
- Server:
  - `AUTH_ADDITIONAL_ORIGINS` accepts extra WebAuthn origins;
  - `ANDROID_ASSETLINKS_SHA256` fingerprints are validated, converted to
    `android:apk-key-hash:` origins, and served at
    `/.well-known/assetlinks.json`;
  - both are wired in the AWS-hosted and on-prem auth entrypoints.

Validation:

- Android unit tests: **75 core + 38 app**, 0 failures; `testDebugUnitTest`
  successful;
- server typecheck and suite still pass (84 passed, 2 skipped);
- new Android tests: `ServerConfigTest`, core invite client test.

Not done / limits:

- No Android Key Attestation yet; on-prem auth has attestation disabled.
- No QR-code server enrollment; fields are manual.
- No settings screen to change/remove an organization profile yet.
- TLS pinning is mandatory; customer certificates should provide stable SPKI
  pins (Let's Encrypt rotation will break pins unless the app is updated).
- No federation, no push, and no admin federation allowlist UI.
- No on-device run of the runtime enrollment flow yet.
