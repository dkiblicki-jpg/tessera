# Audit readiness pack — DRAFT

> This is an internal preparation document for external crypto/protocol,
> server and mobile assessments. It is not an audit report.

## 1. Scope to be reviewed

1. **Cryptographic integration**
   - 1:1 Signal Protocol via official libsignal (Android/iOS/server test
     vectors); Double Ratchet/PQXDH parameters; no custom 1:1 crypto.
   - Attachment encryption (`AttachmentCipher`) and per-device file keys/AAD.
   - Safety numbers, key-change handling, TOFU limitations.
   - DPoP/ES256, JWT issuer/audience, KMS field encryption and AAD.
   - Recovery codes (Argon2id), TOTP, passkey/WebAuthn, step-up.
2. **Auth and device lifecycle**
   - Registration, passkey+TOTP, new-device approval, refresh rotation/reuse
     detection, step-up, device revoke, recovery, account deletion.
   - Attestation verifiers (Play Integrity/App Attest), replay cache,
     challenge/nonce binding.
3. **Relay and data handling**
   - Opaque envelopes, TTL ≤7 days, ack/delete, no message tables/backups/PITR,
     idempotency, rate limits, quotas, multi-instance wake.
   - No message plaintext in logs/DB/telemetry.
4. **Mobile and storage**
   - SQLCipher schema/migrations, Android Keystore, Secure Enclave, local
     retention/purge, screenshot protection, no plaintext backup.
   - Push/SMS generic payloads and provider metadata.
5. **Operations**
   - Deployment/IAM/KMS policies, secrets, monitoring/runbooks, DR/backup
     constraints, on-call/incident response.

Out of scope for the beta audit unless separately commissioned: MLS/group
chats, contact discovery, sealed sender, key transparency, production store
operations.

## 2. Evidence index

| Area | Evidence |
|---|---|
| Architecture/trust boundaries | [architecture](architecture.md), [threat-model](threat-model.md) |
| Crypto spec | [crypto-spec](crypto-spec.md) |
| API/data model | [api-and-data-model](api-and-data-model.md), [OpenAPI](../openapi.yaml) |
| Retention | [retention](retention.md) |
| Tests | [testing](testing.md), [evidence/](evidence/) |
| Auth/device/passkey | [identity tests](../server/test/identity.test.ts), [HTTP tests](../server/test/identity-http.test.ts), [attestation](../server/test/attestation.test.ts) |
| Relay | [relay evidence](evidence/2026-12-30-relay-two-instance-live.md), [quota evidence](evidence/2026-12-30-relay-storage-quota.md) |
| Mobile | [mobile](mobile.md), [Android README](../android/README.md), [iOS README](../ios/README.md) |
| Supply chain | [SDLC](sdlc-and-supply-chain.md), [Android SBOM](evidence/2026-12-30-android-sbom.md), [server SBOM](evidence/2026-12-31-server-sbom.md) |
| Known deviations | [deviations](deviations.md) |

## 3. Reproduce locally

```powershell
cd server
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test

cd ..\android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest --no-daemon
.\gradlew.bat :app:assembleDebug --no-daemon
```

Optional live PostgreSQL tests require `TEST_DATABASE_URL`; see
[testing](testing.md). Android instrumentation requires an emulator; API37
observed: 10 core + 1 Compose UI test. iOS simulator CI is green (2027-01-01,
50 core + 7 app tests); signed/device/TestFlight remains unverified.

## 4. Known residual risks to disclose to the auditor

- No key transparency (TOFU first contact) — `DEV-006`.
- X25519 keys are hardware-wrapped, not non-exportable — `DEV-003`.
- No sealed sender; server sees IP/time/size and transit sender — `DEV-008`.
- No server moderation/report intake; only a support-email report link — `DEV-010`.
- Push is best-effort/generic — `DEV-005`.
- Relay has no backup; lost envelopes are retried by sender — `DEV-007`.
- Local deletion timing is OS-bounded — `DEV-004`.
- Recovery warning depends on SMS/trusted-device UI — `DEV-019`.
- Attestation is one-shot at registration/login; per-request assertions are
  not implemented — `DEV-015`.
- iOS tests/build are unobserved.

## 5. Access/artifacts needed from the project owner

- Read-only repository remote and a fixed commit/version.
- Staging environment, synthetic accounts/devices and provider sandboxes.
- Explicit permission to use no production keys/user data.
- Point of contact for architecture/crypto/auth and mobile.
- Confirmation of the AGPL decision and distribution model before any audit
  report is used for beta.

## 6. Open questions for the auditor

1. Is the server-side use of libsignal test vectors only, and does the chosen
   AGPL model affect the audit scope?
2. Is the attachment AAD/version design and cross-platform implementation
   sound?
3. Are auth/device/step-up/recovery flows resistant to replay, rollback and
   cross-account confusion?
4. Does any path write message plaintext to logs, crash reports or backups?
5. Are the multi-instance wake/ack/TTL semantics safe under failover?
6. Does the iOS implementation match the reviewed Android/server behavior?

## 7. Status

- Audit vendor: not selected.
- Audit scheduled: no.
- This pack is ready to share only after the AGPL/privacy decisions and
  staging environment are resolved.
