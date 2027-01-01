# Beta test plan — DRAFT

This plan covers the **internal dogfood → closed beta** path in
[rollout.md](rollout.md). Groups and contact discovery remain feature-flagged
off for this beta scope.

## 1. Entry criteria

- Android and iOS signed internal builds available.
- iOS builds/tests observed on macOS CI; Android instrumentation observed on
  the target API level.
- Staging server, databases, KMS, SMS, push, Play Integrity/App Attest credentials
  available, with no production user data.
- Privacy policy, Data Safety/App Privacy labels, AGPL decision and support
  mailbox/URL approved.
- Beta cohort/NDA/support channel and on-call named.
- Known open deviations reviewed and accepted for beta.

## 2. Environments and accounts

| Environment | Purpose | Data |
|---|---|---|
| Local/unit | deterministic crypto/auth/relay tests | synthetic |
| Staging | Android/iOS E2E, provider sandboxes, load | synthetic accounts only |
| Internal dogfood | employees, real devices | test accounts; no customer data |
| Closed beta | 200–1000 external users | consent/NDA; production data policy |

- Test phones may use dedicated SMS numbers; never real personal contacts.
- Builds must be traceable to a commit and SBOM.
- Production keys and user data are out of scope for testing.

## 3. Functional test matrix

### Auth / device lifecycle
- Registration with SMS + passkey + TOTP + recovery codes.
- Passkey + TOTP login; new device pending → approve from trusted device.
- Passkey add/rename/remove; recovery-code rotation; TOTP reset; step-up for
  device approve/revoke, recovery rotate, TOTP reset, account delete.
- Lost TOTP, lost passkey and full 72h recovery; trusted-device cancel of a
  pending recovery request (Android/iOS).
- Sign out wipe, local history clear, device rename/revoke, revoke-all.
- Account deletion removes auth/device metadata and queues relay deletion.

### Messaging / attachments
- 1:1 text send/receive online and offline (airplane mode, process death).
- Multi-device fan-out; self-device sync; delivery/read receipts.
- Attachments up to 4 MiB (chunking, retry, cancel, save, expiry).
- TTL ≤7 days: envelope disappears after ack and after expiry; no server
  history, no backup/PITR.
- Blocked sender: drop+ack before decryption; report link opens support email
  (no automatic content).
- No plaintext in logs, DB, crash reports, push payloads or network capture.

### Security / resilience
- TLS 1.3 pinning, pin mismatch fail-closed, MITM test.
- DPoP replay/refresh reuse, revoked device rejection, access-token residual
  ≤5s through relay cache.
- Attestation success/failure/replay/challenge binding (real provider sandbox).
- Rate limits, quotas, 1 MiB envelope limit, 10k/64 MiB per-routing quota.
- Two relay instances + PostgreSQL wake bus; failover/restart; queue age and
  retry behavior.
- Push delay/denial; SMS failure; KMS outage; auth introspection outage
  (fail-closed).
- iOS backgrounding/termination and Android Doze/WorkManager behavior.

### Privacy / local data
- Local SQLCipher at-rest checks; no plaintext backup; screenshot protection.
- 7-day local retention on foreground/background/unlock; purge on account/sign
  out; per-chat and all-history delete; contact/block removal.
- App Privacy/Data Safety behavior matches published labels.
- Privacy policy/support links resolve; report email contains no automatic
  message content.

## 4. Device/platform matrix

- Android: API 29, 31, 33, 35 and the current target emulator/API (37 observed);
  at least one physical device for Keystore/StrongBox-adjacent checks.
- iOS: iOS 15, 16, 17, 18 (minimum iOS 15); at least one physical device for
  Secure Enclave/App Attest/APNs.
- Network: Wi-Fi, mobile data, captive portal, high latency, airplane mode.
- Locales/time zones: at least en/ru; 12h/24h time; timezone change.
- No claim of device coverage until results are attached to a release.

## 5. Exit criteria

- No open P0/P1.
- Crash-free ≥99.5% over beta observation window.
- Relay availability ≥99.95%; delivery p95 ≤2s under test conditions.
- TTL deletion 100%; no relay backup/PITR; no server-readable plaintext.
- Auth/passkey/TOTP/recovery success ≥99.9%; no account-takeover regression.
- No high/critical security finding open; medium accepted with owner/date.
- iOS and Android store internal/closed tracks pass review.
- Support load within capacity; incident and rollback dry-run passed.

## 6. Triage and reporting

- Severity: P0 plaintext/auth bypass/TTL loss; P1 data loss/security/availability
  critical; P2 functional; P3 UX.
- P0/P1: stop beta rollout, open incident, preserve evidence without content.
- Feedback goes through the support channel; do not request message keys or
  screenshots containing private content.
- Security reports use [SECURITY.md](../SECURITY.md).

## 7. Roles

- Release Manager: go/no-go, store tracks, rollback.
- Security: crypto/auth findings, attestation, incident.
- SRE/Platform: staging, load, DR, on-call.
- Mobile: Android/iOS builds, device matrix, store metadata.
- Privacy/Legal: policy, Data Safety/App Privacy, AGPL, DPAs.
- Product/Support: beta cohort, feedback, triage, communications.

## 8. Status

- Plan exists; execution depends on signed builds, staging/providers
  and external approvals. iOS simulator CI is green (2027-01-01). No beta date
  is implied by this document.
