# Dedicated federation signing key (on-prem and hosted) — 2027-01-01

Separated federation signing from the auth JWT signing key for on-prem and
hosted deployments:

- `LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE` and
  `LOCAL_KMS_FEDERATION_SIGNING_KEY_ID`;
- `pnpm onprem:init` now generates `federation-signing.pem`;
- if the new variables are absent, the auth signing key is used as a
  compatibility fallback; production should set them;
- `buildAuthApp` publishes `federationKeys` in
  `.well-known/tessera-federation.json` while `/.well-known/jwks.json` remains
  the auth-key set;
- `FederationService` signs and verifies federation JWTs with the dedicated
  key;
- on-prem auth passes the dedicated key;
- hosted auth uses `KMS_FEDERATION_SIGNING_KEY_ID` (defaults to
  `KMS_SIGNING_KEY_ID` for compatibility) and builds a second
  `AwsKmsKeyService` for federation.

Validation:

- server suite: **101 passed, 2 skipped (103)**; typecheck passes;
- `pnpm onprem:init` was run in a temporary directory and produced
  `master.key`, `jwt-signing.pem`, `federation-signing.pem` and the expected
  environment output;
- test verifies the federation metadata publishes the dedicated keys while
  the auth JWKS remains different.

Still open:

- Android Key Attestation, receipts forwarding and live two-server TLS test.
- Peer-signed federation responses were implemented in a later slice.
