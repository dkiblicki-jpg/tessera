# iOS AuthClient tests for recovery rotation, TOTP reset, device/passkey management — 2026-12-31

Added XCTest cases to `ios/Tests/TesseraCoreTests/AuthClientTests.swift`:

- `testRotateRecoveryCodesSendsHashesAndStepUpToken`:
  - stored access token is attached as `DPoP access-1`;
  - endpoint `/v1/account/recovery-codes/rotate`;
  - body contains `code_hashes` and `step_up_token`;
  - response `{count: 10}` is returned.
- `testResetTotpSendsSecretCodeAndStepUpToken`:
  - endpoint `/v1/account/totp/reset`;
  - body contains `secret_base32`, `code`, `step_up_token`;
  - response `{confirmed: true}` is consumed.
- `testRenameDeviceSendsNameAndDpopAuth`:
  - endpoint `PATCH /v1/devices/device-1`;
  - DPoP authorization;
  - body contains `name`.
- `testBeginAddPasskeySendsStepUpToken`.
- `testCompleteAddPasskeySendsWebAuthnResponse`.
- `testListPasskeysParsesMetadata` (incl. label).
- `testRenamePasskeySendsLabel`.
- `testRemovePasskeySendsStepUpToken`.

These tests are written but **not compiled or executed** locally: there is no
Xcode/Swift toolchain on Windows. `ios-core-build` remains unobserved.

iOS core test count is now 50 (previously 42); app tests remain 6.
