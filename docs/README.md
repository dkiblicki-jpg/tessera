# Документация Tessera

| Документ | Содержание |
|---|---|
| [scope.md](scope.md) | Scope v1.0, требования, вне scope, платформенные ограничения |
| [architecture.md](architecture.md) | Компоненты, trust boundaries, потоки, хранение, DR |
| [threat-model.md](threat-model.md) | Модель нарушителя, STRIDE, privacy impact assessment |
| [crypto-spec.md](crypto-spec.md) | libsignal/MLS, ключи, вложения, KMS, TLS, recovery |
| [api-and-data-model.md](api-and-data-model.md) | API, схема accounts/relay, отсутствие message-таблиц |
| [retention.md](retention.md) | Расписание хранения, удаление, доказательства |
| [mobile.md](mobile.md) | Android `:core` (реализован) и iOS `TesseraCore` (macOS CI observed green 2027-01-01), storage/push/UI |
| [contact-discovery.md](contact-discovery.md) | OPRF/Bloom design v1.1; v1.0 disabled |
| [testing.md](testing.md) | Матрица обязательных тестов и блокирующие критерии |
| [sdlc-and-supply-chain.md](sdlc-and-supply-chain.md) | CI/CD, SBOM, подписанные сборки, review gates |
| [operations.md](operations.md) | SLO, метрики, алерты, on-call |
| [runbooks.md](runbooks.md) | Runbooks и incident response |
| [beta-readiness.md](beta-readiness.md) | Блокеры beta и необходимые внешние ресурсы |
| [rollout.md](rollout.md) | Пилот, staged rollout, rollback, поддержка |
| [deviations.md](deviations.md) | Реестр компромиссов и открытых рисков |
| [privacy-policy-draft.md](privacy-policy-draft.md) | Черновик privacy policy (требует legal review) |
| [data-safety.md](data-safety.md) | Черновик Data Safety/App Privacy mapping |
| [agpl-decision.md](agpl-decision.md) | Варианты решения AGPL/libsignal (decision pending) |
| [audit-readiness.md](audit-readiness.md) | Пакет для внешних аудитов |
| [beta-test-plan.md](beta-test-plan.md) | План internal dogfood/closed beta и exit criteria |
| [store-readiness.md](store-readiness.md) | Чеклист Google Play/App Store/TestFlight |
| [access-and-beta-setup.md](access-and-beta-setup.md) | Пошаговая настройка внешних доступов/аккаунтов/legal для beta |
| [next-steps-after-ci.md](next-steps-after-ci.md) | Что делать после зелёного CI: staging, signing, TestFlight/Play internal, dogfood |
| [distribution-constraints-rf.md](distribution-constraints-rf.md) | Ограничение Apple/Play для РФ: Android-only pilot, иностранное юрлицо/партнёр, риски |
| [android-only-gcp-pilot-plan.md](android-only-gcp-pilot-plan.md) | **Superseded**: предыдущий план Android-only pilot на GCP |
| [self-hosted-architecture.md](self-hosted-architecture.md) | Новая модель: отдельный сервер у каждой организации, on-prem deployment, enrollment, KMS/TLS/admin |
| [federation-architecture.md](federation-architecture.md) | Cross-org федерация: адреса, discovery, server keys, envelope forwarding, allowlist |
| [Docker Compose deployment](../deploy/onprem/README.md) | Single-node pilot: auth, relay, PostgreSQL 18, Caddy/TLS, admin UI; run-tested on WSL2 Ubuntu with localhost/internal CA, not yet on a customer Linux host/public ACME |
| [Federation lab](../deploy/federation-lab/README.md) | Два on-prem сервера (`a/b.tessera.test`) с раздельными auth/relay/PostgreSQL, TLS lab CA, signed federation, key rotation и block/unblock |
| [On-prem operations runbook](runbooks/onprem-operations.md) | Backup/restore, admin lockout recovery, signing-key rotation, health/version, update procedure и limits |
| [Android pilot release runbook](runbooks/android-pilot-release.md) | Release signing, assetlinks, one universal APK, MDM/sideload, device E2E checklist и known limits |
| [iOS release runbook](runbooks/ios-release.md) | Apple team/profile gates, associated-domain constraint, archive/TestFlight script and device E2E checklist |

> Evidence-файлы в `evidence/` — point-in-time записи. Актуальный статус CI:
> [2027-01-01-ci-green.md](evidence/2027-01-01-ci-green.md) (все jobs зелёные,
> кроме ожидаемо skipped `dependency-review`); более старые записи могут
> описывать состояние до этого запуска.

Корневой [README](../README.md) содержит честную матрицу готовности.
`openapi.yaml` — контракт API. Реализованы relay core, auth-core
(регистрация, passkey+TOTP, step-up, device approval/revoke, account deletion,
refresh, DB rate limits, relay drain outbox, push FCM/APNs, prekey bundle/OTK,
device identity card,
DPoP WebSocket wake, Play Integrity + App Attest server verifiers and Android/iOS providers (not E2E/credentials), Postgres LISTEN/NOTIFY wake bus (two-instance live relay tested), relay per-device rate
limits, 2-code/72h recovery reset, lost-passkey/lost-TOTP recovery, SMS
fallback for lost TOTP (after passkey) and lost passkey (after TOTP)), Android
`:core` (84 unit + 10 instrumentation, API37 schema v8) + `:app` auth/account + 1:1 chat UI + contact QR add/my QR + safety-number QR + key-change warning + pending recovery cancel + recovery-code rotation + TOTP reset + backup passkey + passkey list/remove/rename + device rename + local chat/contact removal + clear local history + local block + support-email report link + Play Integrity nonce binding + attachments/FCM push client (38 unit,
assembleDebug; passkey/HTTPS/backend не E2E) и iOS `TesseraCore` source (50
тестов; TesseraSession bootstrap/reopen, LocalContacts/conversation summaries,
AuthClient+recovery+push-token,
PasskeyCeremony, APNs PushNotificationCoordinator, text/attachment
ChatTransport with per-device copies/retry, DPoP WebSocket wake,
Android-compatible AttachmentCipher, Argon2id/TOTP, App Attest provider;
XcodeGen app target и 7 app unit-тестов; macOS CI jobs `ios-core-build` и
`ios-app-build` observed green 2027-01-01: 50 core + 7 app tests).
Edge WAF (IaC-модуль добавлен, не развёрнут), Android attachment/multi-device E2E, production FCM/APNs E2E; iOS signed app/TestFlight/device tests пока нет (CI simulator green); XcodeGen app/UI добавлены как unsigned simulator target.
