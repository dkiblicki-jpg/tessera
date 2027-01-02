# App Store / Google Play readiness — DRAFT

> Beta/TestFlight/internal-track submission requires the items below. Some are
> legal/product decisions, not engineering tasks. Do not submit while the
> AGPL, privacy and report/moderation decisions are open.

## 1. Shared prerequisites

- [ ] Privacy policy URL published and reachable.
- [ ] Support URL/e-mail published and monitored.
- [ ] Account deletion instructions/URL (in-app flow exists).
- [ ] Data Safety (Play) and App Privacy (iOS) answers completed from
      [data-safety.md](data-safety.md), including E2E content, metadata,
      subprocessors and retention.
- [ ] Content rating/age policy (18+ proposed).
- [ ] Export/encryption compliance answers (TLS 1.3 + E2E; legal review).
- [ ] AGPL/libsignal decision and notices resolved
      ([agpl-decision.md](agpl-decision.md)).
- [ ] UGC policy: block exists, support-email report exists; server-side
      report intake/moderation decision and store review notes prepared.
- [ ] Privacy/legal review of the beta jurisdictions.
- [ ] Support/on-call contact and escalation path.
- [x] App icon assets generated for Android/iOS (placeholder brand mark;
      Android adaptive icon added; iOS icons RGB/no alpha; Product/brand
      approval still required).

## 2. Google Play

- [ ] App ID `com.tessera.app`; Play Console app and Play App Signing.
- [ ] Signed AAB from CI; versionCode/versionName and release notes.
- [ ] Internal testing track first, then closed testing.
- [ ] Store listing: title, short/full description, phone screenshots,
      support/privacy URLs. Play icon and feature graphic are present as
      placeholder brand assets; brand approval pending.
- [ ] Data Safety form (see mapping).
- [ ] App content: content rating, target audience/age, UGC handling,
      account deletion, ads declaration (no ads).
- [ ] Permission declarations: camera (QR), notifications, photos/files;
      no contacts/location.
- [ ] Testing instructions for reviewers, including a synthetic account and
      the 2FA/new-device flow.
- [ ] Report abuse flow explanation: support-email link, block, no automatic
      message content; no server moderation yet.
- [ ] Release tracks and rollout halt/rollback owner.

## 3. Apple App Store / TestFlight

- [ ] Bundle id, Apple Developer team, signing profile and TestFlight app.
- [ ] Associated Domains entitlement matching WebAuthn RP ID; App Attest
      entitlement; APNs production/sandbox key/profile.
- [x] App privacy manifest added (`TesseraApp/PrivacyInfo.xcprivacy`):
      tracking false, FileTimestamp reason C617.1 for local attachment
      timestamp cleanup.
- [ ] Final dependency/SDK privacy-manifest audit (libsignal/SQLCipher/Firebase
      manifests and required-reason APIs); iOS simulator CI compiles (2027-01-01),
      but SDK manifest/device behavior remains unverified.
- [ ] App Privacy answers and privacy policy URL.
- [ ] App Review notes including passkey/TOTP, new-device approval, recovery,
      account deletion, report/block and no message history.
- [ ] Export compliance for encryption; uses non-exempt encryption? confirm
      with legal/Apple.
- [ ] Screenshots/description; age rating; support URL. Icon asset is present
      (`Assets.xcassets/AppIcon.appiconset`, `store/ios/AppIcon-1024.png`);
      brand approval and Xcode asset-catalog validation pending.
- [ ] TestFlight internal first, then external/closed beta review.
- [ ] UGC/report/block review notes; support-email report link is not a
      server moderation system.

## 4. Build and release evidence

- [ ] Signed Android AAB and iOS archive tied to a commit/version.
- [ ] SBOMs (Android + server; iOS still missing), provenance/signature policy.
- [ ] Test reports: server, Android JVM, Compose UI/instrumentation, iOS
      simulator tests.
- [ ] Privacy labels/Data Safety mapping checked against runtime telemetry.
- [ ] No test keys, no debug endpoints, no production credentials in source.

## 5. Explicitly not ready in this tree

- iOS unsigned simulator CI has passed, and release env/archive configuration
  exists; no signed iOS build, TestFlight or physical-device run yet.
- Android has a signed pilot universal APK/AAB (local pilot key); no Play App
  Signing and no production key custody.
- Production KMS/FCM/APNs/Play Integrity/App Attest/Twilio credentials are
  absent.
- AGPL decision, privacy/DPIA legal approval and external audits are pending.
- Server-side report intake/moderation is absent; only the support-email link
  exists.
- `TesseraSupportEmail`/`SUPPORT_EMAIL` and privacy/support URLs are not
  configured in the repository.
- Real device/store review results are unobserved.
- Store screenshots and localized listings are not produced; the generated
  icon/feature graphic are placeholders requiring brand approval.
