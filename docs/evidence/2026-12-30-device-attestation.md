# Device attestation (Play Integrity + Apple App Attest) evidence — 2026-12-30

Server:

- `identity/attestation.ts`:
  - `PlayIntegrityVerifier` calls Google
    `https://playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken`
    with a service-account JWT (`playintegrity` scope);
  - requires `PLAY_RECOGNIZED`, `MEETS_DEVICE_INTEGRITY`, matching package name
    and request timestamp within 10 minutes;
  - `AppAttestVerifier` uses `node-app-attest@2.2.0` (`verifyAttestation`);
    the iOS token is JSON `{keyId, attestation}`, the challenge is the one-time
    registration/login ticket;
  - `CompositeAttestationVerifier` routes Android to Play Integrity and iOS to
    App Attest;
  - errors are mapped to `403 attestation_failed`;
  - verifier is optional in unit tests; `auth-main` requires
    `PLAY_INTEGRITY_PACKAGE_NAME`, `PLAY_INTEGRITY_SECRET_ARN`,
    `APP_ATTEST_BUNDLE_ID`, `APP_ATTEST_TEAM_ID` and
    `APP_ATTEST_ALLOW_DEVELOPMENT` (default false).
- `IdentityService` verifies the token at `completeRegistration` and
  `verifyLoginTotp`; missing token when the verifier is configured is
  `attestation_required`; it passes the device platform and ticket challenge.
- Tests:
  - 3 `PlayIntegrityVerifier` tests (valid, bad package/app/device/stale,
    non-200);
  - 2 `AppAttestVerifier` tests (valid challenge binding, invalid JSON/verdict/
    platform/config);
  - 1 composite routing test;
  - identity gate test (missing/bad/good token, verifier call count).

Android:

- `com.google.android.play:integrity:1.4.0`.
- `PlayIntegrityAttestation` requests a standard integrity token; zero cloud
  project number returns `null` (dev only).
- `TesseraAuthClient` sends `device.attestationToken` on registration and
  TOTP-login; `AuthConfig` reads `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER`.
- Core test verifies the token is included in the request.

iOS:

- `Sources/TesseraCore/AppAttestProvider.swift`:
  - `AppleAppAttestProvider` generates a fresh App Attest key per flow,
    computes `clientDataHash = SHA-256(challenge)`, calls `attestKey`, and
    returns JSON `{keyId, attestation}`;
  - `AttestationProvider` is consumed by `TesseraAuthClient`;
  - `TesseraAuthClient` registers/logs in with this provider; the XcodeGen
    `TesseraApp` now has auth UI (SMS/passkey/TOTP/recovery-code enrollment);
    the app target build/device flow is still unobserved.

Verification status:

- Server unit/typecheck (including `node-app-attest` import) and Android build
  pass.
- No real Google Cloud/Apple credentials, no live token/attestation decode, no
  physical-device Play Integrity or App Attest test.
- No attestation token replay cache; a token is timestamp/challenge-checked
  but not one-time server-side.
- iOS Swift package/app has not been compiled in this Windows environment;
  `ios-core-build` CI job result is still unobserved.

Limitations:

- App Attest assertions are not implemented; only the one-shot attestation is
  verified at registration/login.
- `TesseraAuthClient` calls `AppleAppAttestProvider` at registration and
  login; the app target has a development App Attest entitlement placeholder
  and auth UI, but associated-domain provisioning, lost-passkey/TOTP recovery
  UI and device flows are still absent (DEV-016).
- Attestation does not prove device/key safety; it is one layered signal
  (threat model).
