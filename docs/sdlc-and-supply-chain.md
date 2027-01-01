# 9. SDLC, безопасная цепочка поставки и CI/CD

## 9.1 Роли и gates

| Роль | Ответственность |
|---|---|
| Product Owner | scope, risk acceptance, rollout/rollback, legal-координация |
| Security Lead | threat model, crypto review, security sign-off, incident commander |
| Tech Lead | архитектура, code review, совместимость, reliability |
| Privacy/Legal | DPIA, retention, провайдеры, legal requests, AGPL |
| SRE/On-call | SLO, алерты, runbooks, DR, capacity |
| Release Manager | signing, store submission, staged rollout, rollback |
| QA | test plan, device matrix, regression, accessibility |

Обязательные gates для любого изменения кода/инфраструктуры:

1. Design review для изменений протокола, auth, хранения, сети, KMS, CI/CD.
2. Threat model delta (если меняется trust boundary/данные).
3. Code review ≥2 reviewers; для crypto/auth — security reviewer.
4. Автотесты: unit/integration; crypto vectors; fuzz smoke.
5. SAST/DAST/SCA/secret scan; SBOM; license check.
6. Mobile: build release, lint, instrumentation, baseline profile, pinning
   проверка, no cleartext, no debug logging.
7. Manual security checklist (MASVS) для release.
8. Privacy review при новых данных/разрешениях/провайдерах.
9. Rollback/feature-flag plan; мониторинг и алерты.
10. Security sign-off; Release Manager approval.

## 9.2 Ветвление и review

- Trunk-based, короткоживущие ветки; protected `main`.
- Mandatory reviews, CODEOWNERS для `crypto/`, `auth/`, `infra/`,
  `.github/workflows/`, store configs.
- No direct push; signed commits; linear history; merge queue.
- Секреты: secret scanning blocking; pre-commit hooks; no keys in history.
  Если секрет утёк — rotate немедленно и считать историю скомпрометированной;
  удаление из git недостаточно.
- Dependency update policy: critical ≤7 дней, high ≤30, medium ≤90; pin
  transitive deps; lockfile review; no unmaintained crypto libs.
- Release notes: security-relevant изменения, миграции, rollback.

## 9.3 CI pipeline (GitHub Actions как reference)

```text
PR:
  lint + format check
  typecheck + unit
  integration (PGlite / ephemeral Postgres service)
  crypto vectors (libsignal pinned)
  SAST (Semgrep/CodeQL), secrets (gitleaks), SCA (OSV/Dependabot)
  license check (AGPL alert!)
  container build (if any) + Trivy
  IaC scan (Checkov/tfsec) + plan
  mobile: Android core+app JVM tests, debug APK, instrumentation test APK and
          API-35 emulator connected test, R8 release AAB; signing only in
          protected release env; iOS core via `ios-core-build` macOS job
          (observed green 2027-01-01); iOS XcodeGen app/UI via `ios-app-build`
          (unsigned simulator, observed green 2027-01-01); signed app/TestFlight/device
          tests and associated-domain/APNs entitlements absent)
  SBOM generation (CycloneDX): server SBOM + Android :app:androidSbom
          (releaseRuntimeClasspath; no Plugin Portal dependency)
  build provenance / attestation (SLSA)
  sign containers with cosign (keyless OIDC)
  required checks → merge queue

Tag/release:
  reproducible build (locked toolchain, container digests)
  SBOM + provenance attached to release
  KMS/HSM-backed signing (Android Play App Signing / Apple cert)
  Android AAB signed; iOS archive signed; TestFlight/Internal track
  release manifest: version, commit, SBOM hash, signature, approvals
  staged rollout via Play phased release/App Store phased release
```

- Android release signing is injected only as `TESSERA_RELEASE_STORE_FILE`,
  `TESSERA_RELEASE_STORE_PASSWORD`, `TESSERA_RELEASE_KEY_ALIAS` and
  `TESSERA_RELEASE_KEY_PASSWORD` in a protected release environment; partial
  configuration fails the build. CI builds an unsigned R8 AAB and never has a
  production key. The signing hook was verified once with a temporary local key
  (deleted, not committed); production key/Play App Signing remain a release
  gate.
- CI runners: ephemeral; OIDC to cloud; no long-lived secrets; least privilege;
  separate signing job with restricted environment/approval.
- Signing keys: HSM/KMS/CI secret store; never in repo, never in logs; dual
  control; rotation/revocation plan. Android upload key in HSM with Play App
  Signing; iOS distribution cert/private key in secure macOS runner/escrow with
  restricted access.
- Artifacts: immutable, digest-addressed, retention; provenance links source
  commit and SBOM. Consumers verify signature.
- Build reproducibility: pinned SDK/NDK/Xcode versions via toolchain files;
  document non-reproducible artifacts.
- iOS CI requires macOS; current Windows dev environment cannot validate iOS
  build. `ios-core-build`/`ios-app-build` are observed green (2027-01-01,
  Xcode 26.0.1, 50+7 tests), but signed/TestFlight/device validation remains
  outstanding — DEV-011.
- No dependency confusion: private registry/proxy, scoped packages, lockfile,
  integrity hashes, allowlist for crypto libs.

## 9.4 SBOM и supply chain

- CycloneDX JSON для каждого backend/image/mobile build; включать direct +
  transitive, версии, license, hashes. Syft/gradle plugin/CocoaPods SPDX.
- Текущая реализация: server — Syft; Android — Gradle task
  `:app:androidSbom` по resolved `releaseRuntimeClasspath`. Android SBOM
  содержит components/purls; licenses/hashes, signed SBOM и independent
  validation пока не добавлены. Evidence:
  [Android SBOM](evidence/2026-12-30-android-sbom.md); latest release/SBOM
  re-verification: [release hardening](evidence/2026-12-31-release-hardening.md).
  Local server production SBOM attempt: [server SBOM](evidence/2026-12-31-server-sbom.md).
- SBOM подписан/приложен к релизу; хранится ≥ срок поддержки.
- VEX для известных CVE; SCA alerts triage SLA. Критичные CVE в crypto/auth —
  блокер.
- Dependency review: запрет новых crypto-библиотек без security review;
  не использовать неподдерживаемые/архивные.
- Контейнеры: distroless/base image digest pin; read-only root; no shell;
  cosign signature verification at admission.
- SLSA Build Level 3 target; provenance generated by CI; release verification
  checklist.
- License compliance: libsignal AGPL must be flagged and legal-approved
  (DEV-009); not silently shipped.

## 9.5 Тестовая пирамида

- Unit: парсеры, domain, TTL, validation, crypto wrappers.
- Integration: API + PostgreSQL (PGlite/ephemeral), relay TTL, auth flows;
  WebAuthn with software authenticator (tests only, real crypto signatures).
- Contract: OpenAPI validation, mobile/backend compatibility.
- E2E: two/three devices (emulator/simulator), prekey exchange, message,
  attachments, offline, ack, key change, new device, recovery.
- Crypto: libsignal vectors, property-based, fuzz parsers, tamper tests.
- Mobile instrumentation: Compose/Espresso, XCTest; background, low network,
  permissions, keychain/keystore.
- Non-functional: load (upload/pull), soak (7d simulation/clock), chaos
  (DB/redis/provider failure), failover, DR drill.
- Security: SAST/DAST/SCA, MASVS/MASTG, pentest, privacy review, packet
  capture, log/crash PII checks, backup exclusion.
- Store readiness: Data Safety/privacy labels, account deletion, permissions,
  export compliance, AGPL disclosure.

## 9.6 Definition of Done для изменения

- [ ] Код + тесты + документация обновлены.
- [ ] Threat model/приватность затронуты и обновлены.
- [ ] Нет новых PII/секретов в логах/аналитике.
- [ ] Миграции обратимы/совместимы; rollback plan.
- [ ] Мониторинг/алерты для нового поведения.
- [ ] Security review (если нужно), SBOM/SAST/SCA зелёные.
- [ ] Release notes/rollout plan.

## 9.7 Управление уязвимостями

- Каналы: security@ domain, PGP key, bug bounty (после GA), GitHub Security
  Advisories. SLA первичного ответа 72h (critical 24h).
- Triage: CVSS/EPSS + reachability; crypto/auth critical — patch within 7d,
  coordinate disclosure.
- Patch release procedure: hotfix branch, same gates (fast-track), signed,
  staged rollout; regression tests.
- Public disclosure after fix, с credit; avoid раскрытия деталей до патча.
- Dependency incidents: SBOM позволяет найти затронутые версии/устройства.
- Mobile update: store review latency; feature flags/серверные kill switches
  не должны ломать E2EE; critical security fix может требовать force update
  (policy: old versions warn/block after срок).

## 9.8 Документация и обучение

- Architecture/ADR, crypto spec, API, runbooks, on-call handbook.
- Security onboarding для разработчиков: секреты, E2EE-инварианты, логи,
  threat model, review checklist.
- Tabletop exercises: server compromise, device theft, legal request, key
  compromise, supply-chain incident.
- Метрики обучения: phishing simulation? Не использовать сообщения.
