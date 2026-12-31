# iOS passkey ceremony evidence — 2026-12-30

Added:

- `PasskeyCeremony` (`@MainActor`, `AuthenticationServices`):
  - `registration(options:presentationAnchor:)` calls
    `ASAuthorizationPlatformPublicKeyCredentialProvider.createCredentialRegistrationRequest`
    with the server's rpId/challenge/user and returns standard WebAuthn JSON
    (`id`, `rawId`, `type`, `response.clientDataJSON`,
    `response.attestationObject`, `clientExtensionResults`);
  - `assertion(...)` uses `createCredentialAssertionRequest` and returns
    `clientDataJSON`, `authenticatorData`, `signature` and optional `userHandle`;
  - `WebAuthnOptionsParser` maps server options: rpId, challenge, user id/name,
    exclude/allow credential descriptors, userVerification and attestation;
  - the app target's auth UI supplies `ASPresentationAnchor`; the ceremony
  itself remains a TesseraCore API. No production associated-domain/AASA is
  configured yet.
- `PasskeyResponseBuilder` pure JSON builders are tested.

Verification:

- 4 Swift tests (`PasskeyCeremonyTests`) cover response JSON shape, WebAuthn
  options parsing and malformed options.
- iOS tests: **40** in 13 files (written, not run locally; no Xcode/Swift).
- The real system passkey sheet, associated-domain entitlement
  (`webcredentials:<rpId>`), Apple App Site Association, provisioning and
  device tests have not been exercised.
- `ios-core-build` CI job result remains unobserved.

Limitations:

- The XcodeGen app target has a placeholder associated-domain entitlement; the
  production domain, AASA file, signing and App Store setup are still missing,
  so the system passkey sheet cannot yet be verified.
- The app target has auth/chat/settings UI; lost-passkey/TOTP recovery UI and
  QR scanning are still absent. The app build is unobserved.
