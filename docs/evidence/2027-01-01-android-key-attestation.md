# Sprint 1: Android Key Attestation — 2027-01-01

Implemented the Android Key Attestation path end to end in code:

## Android client

- `AndroidKeyAttestationProvider` creates a fresh Android Keystore EC P-256 key
  for each registration/login ticket using `setAttestationChallenge`;
- returns JSON `{certificate_chain: [base64url DER, ...]}`;
- `AppDependencies` selects:
  - Play Integrity when a hosted cloud project number is configured;
  - Android Key Attestation when no Play project is configured (on-prem).
- no private key material leaves the Keystore.

## Server verifier

- `AndroidKeyAttestationVerifier` under
  `server/src/identity/android-key-attestation.ts`;
- validates token shape, platform, challenge, package name, signing
  certificate digest, certificate chain to pinned Google roots, security level,
  verified boot/locked bootloader, patch level policy and revocation;
- `AndroidKeyAttestationVerifier` uses `@attestkit/verifier@0.1.1` as the
  cryptographic implementation;
- pinned Google roots are in
  `server/certs/android-key-attestation-roots/google-attestation-roots.json`
  with fingerprints/source in the adjacent README;
- revocation uses Google's attestation status endpoint and fails closed when
  unavailable;
- on-prem auth now configures the verifier, requires
  `ANDROID_ASSETLINKS_SHA256`, and no longer starts with attestation disabled.

## Tests

- verifier unit tests for chain parsing/challenge binding;
- real synthetic Android KeyDescription certificate-chain test using the same
  AttestKit verifier;
- pinned-root file load test;
- malformed token and platform mismatch tests.

Validation:

- server suite: **105 passed, 2 skipped (107)**; typecheck passes;
- Android core: **84 passed**, app: **38 passed**;
- `:app:assembleDebug` succeeds.

## Still required before production claim

- Run registration/login on a real hardware-backed Android device, including a
  StrongBox-capable device and an emulator rejection check.
- Verify live Google revocation endpoint/cache behavior in the deployment.
- Real rooted/unlocked device test and root rotation drill.
- iOS on-prem use is not supported by this Android-only verifier; iOS remains
  blocked by Apple distribution.
- A later sprint must add the remaining deployment/admin/audit and external
  review gates.
