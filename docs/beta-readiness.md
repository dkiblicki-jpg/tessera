# Beta readiness: blockers and required external inputs

This is a burn-down list for the **closed beta** gate in
[rollout.md](rollout.md). It distinguishes what has been closed locally from
what the project cannot close without accounts, credentials, hardware, or
people.

Beta scope per rollout: 1:1 text/photo, generic push, 1:1 key verification,
new-device approval. Groups and contact discovery are feature-flagged **off**
for beta; they are v1.1, not beta blockers.

> **Pivot 2027-01-01:** продукт переходит на self-hosted сервер у каждой
> организации. Глобальный cloud/auth/relay больше не целевая модель;
> см. [self-hosted-architecture.md](self-hosted-architecture.md) и
> [federation-architecture.md](federation-architecture.md). iOS/Play
> distribution остаются заблокированными без Apple/Google accounts; Android —
> signed APK/MDM. Cross-org — обязательный pilot-scope.

## 1. External resources that are currently missing

| Blocker | What is missing | Who can provide it | Closure criterion |
|---|---|---|---|
| iOS signed build/TestFlight | Apple Developer Program + team, bundle id, associated domain, App Attest/APNs entitlements, distribution signing; currently unavailable from РФ | Apple account owner + foreign entity/partner | CI green (2027-01-01); signed TestFlight internal build, or authorized foreign partner/entity |
| Android signing / Play | Play Console app, Play App Signing, service account; currently unavailable from РФ | Android release owner + foreign entity/partner | signed AAB accepted by Play internal track; or documented Android-only sideload pilot after attestation redesign |
| Attestation/push/SMS | Google Cloud project + Play Integrity service account, Firebase project + APNs key, Twilio account | Platform/security owner | real token/push/SMS E2E against staging |
| Per-org deployment | Customer server, local KMS/HSM or customer KMS, PostgreSQL backup policy, org domain/TLS, admin bootstrap, on-prem packaging/upgrade | Customer + Platform/SRE | install on pilot org; accounts backup/PITR; relay backup off; `/internal/*` private |
| CI/remote | Git remote set; CI observed green 2027-01-01; branch protection, protected environments and release secrets still missing | Repo owner | workflow runs on push; branch protection; release secrets in protected environments |
| Legal/AGPL | Written decision: open-source/AGPL-compatible product, commercial libsignal licence, or replacement | Product + Legal | written legal sign-off before any distribution |
| Privacy | Privacy policy, Data Safety/App Privacy labels, DPIA, support URL, E2E data inventory | Privacy + Legal | approved policy/labels; no unlisted data |
| Audits | Independent crypto/protocol review, Android/iOS pentest (MASVS/MASTG), infra review | Security + vendor | high/critical findings fixed or explicitly accepted with owner/date |
| Beta operations | Tester cohort, NDA/opt-in, support channel, on-call rotation, staging support staff | Product + SRE | named owners and a dry-run incident drill |

## 2. Local work already completed

- Server: TypeScript/Fastify auth + relay + push core; tests and typecheck;
  migrations 001–006; passkey/recovery/device/label management; attestation
  replay cache and challenge binding; no relay envelope backup.
- Android: core + app; 84 core and 38 app JVM tests; 10 core instrumentation
  tests + 1 app Compose UI test observed on API37; release AAB/APK built;
  CycloneDX SBOM (169 components).
- Android/iOS: local block and a user-initiated support-email abuse report
  link; server-side report intake/moderation remains absent.
- App icon assets added for Android/iOS and store listings; screenshots,
  feature graphic, localized descriptions and brand approval remain.
- iOS: 50 core and 7 app tests observed green in macOS CI (Xcode 26.0.1,
  unsigned simulator); signed/TestFlight/device validation remains.
- Local git repository initialized; remote configured and CI observed green
  2027-01-01 (commit `dcbaef9`); branch protection/release environments remain.
- OpenAPI v1 now covers device rename, recovery rotation, TOTP reset and all
  passkey list/add/rename/remove endpoints; Redocly lint validates (warnings
  only).
- Local server production-dependency SBOM generated (CycloneDX, 490
  components); CI `sbom` and `android-sbom` jobs observed success.
- Drafts prepared (not approved): [privacy policy](privacy-policy-draft.md),
  [Data Safety/App Privacy mapping](data-safety.md),
  [AGPL options memo](agpl-decision.md), [audit readiness pack](audit-readiness.md),
  [beta test plan](beta-test-plan.md), [store readiness checklist](store-readiness.md).
- Build outputs are unsigned; no production signing material is present.

## 3. What cannot be closed from this environment

- Apple compile/test/TestFlight and App Attest/APNs live credentials; Apple
  Developer Program is unavailable from РФ (foreign entity/partner required).
- Play Console/signing, Play Integrity live token, Firebase delivery; Play
  Console is unavailable from РФ (foreign entity/partner or Android-only
  sideload after attestation redesign).
- Twilio/SMS and cloud/KMS accounts.
- Terraform registry/cloud apply and edge WAF deployment.
- External audits, privacy/legal sign-off, AGPL decision, beta testers and
  on-call staff.
- Release/signing secrets, protected CI environments, branch protection.

No local code change can honestly remove these blockers. The project remains
**pre-production** until the table above is closed and beta exit criteria are
met.

## 4. Local maximum status

As of 2027-01-01 the local work that can be done without external accounts,
macOS/Xcode, signing material, provider credentials, legal decisions or audit
vendors is exhausted:

- server/relay/auth/push code, migrations, tests and builds;
- Android code, tests, instrumentation (API37), release build and SBOM;
- iOS source/tests/privacy manifest/icon assets compiled and tested in macOS
  CI; signing/TestFlight/device tests still absent;
- local git repository, OpenAPI coverage, privacy/Data Safety/AGPL/audit/beta/
  store documents and app icon/store assets.

Optional local improvements (more UI tests, screenshots, crash telemetry,
per-request attestation, performance/load harnesses) do not change the beta
gate without the external inputs in section 1. Continuing to add unverified
local changes would create false progress. The next real step is for the
project owner to supply the external resources or approve the open legal,
privacy and security decisions. Step-by-step setup:
[access-and-beta-setup.md](access-and-beta-setup.md). Next-stage sequencing:
[next-steps-after-ci.md](next-steps-after-ci.md). Current RF/Android-only plan:
[android-only-gcp-pilot-plan.md](android-only-gcp-pilot-plan.md).
