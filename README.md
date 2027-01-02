# Tessera Messenger

Tessera — проектный репозиторий защищённого мессенджера для Android 10+ и iOS 15+.
Ключевой принцип: **сервер не хранит переписку и не имеет ключей её расшифровки**.
История существует только на устройстве и удаляется через 7 суток. Сервер хранит
лишь временные зашифрованные transport-envelopes (TTL ≤ 7 суток), которые не
являются историей и удаляются после ack или истечения TTL.

> **Статус.** Это не готовый к GA продукт. В репозитории собраны проектные
> артефакты, контракты и реализованные компоненты; окончательный production-статус
> невозможен без внешнего pentest, privacy review, app-store проверок, аудита
> криптографической интеграции и проверки инфраструктуры. Все отклонения от
> исходных требований и все ограничения перечислены в
> [docs/deviations.md](docs/deviations.md), включая те, которые нельзя устранить
> без изменения продукта. Не выдавайте этот репозиторий за сертифицированный
> продукт: ниже приведена честная матрица готовности.
>
> **Pivot 2027-01-01:** целевая модель — self-hosted сервер у каждой
> организации; глобальный cloud-план и AWS/Twilio/Apple/Play как обязательные
> зависимости больше не актуальны. См.
> [docs/self-hosted-architecture.md](docs/self-hosted-architecture.md);
> cross-org федерация — [docs/federation-architecture.md](docs/federation-architecture.md).

## Что реализовано и что проверено

| Область | Артефакт | Статус |
|---|---|---|
| Требования и scope | [docs/scope.md](docs/scope.md) | зафиксировано, есть отложенный scope |
| Архитектура | [docs/architecture.md](docs/architecture.md) | спроектировано |
| Threat model / PIA | [docs/threat-model.md](docs/threat-model.md) | спроектировано, требуется privacy review |
| Криптоспецификация | [docs/crypto-spec.md](docs/crypto-spec.md) | спроектировано; интеграция libsignal требует проверки на целевых устройствах |
| API и модель данных | [docs/api-and-data-model.md](docs/api-and-data-model.md), [openapi.yaml](openapi.yaml) | контракт v1; relay и auth-core реализованы, часть endpoints остаётся контрактом |
| Retention и удаление | [docs/retention.md](docs/retention.md) | relay TTL/ack и Android purge реализованы; полный mobile E2E не подтверждён |
| Мобильные приложения | [android/](android/README.md), [ios/](ios/README.md), [docs/mobile.md](docs/mobile.md) | Android `:core` (libsignal/SQLCipher/Keystore/DPoP/relay/retention/AuthApi + prekey/safety/WS wake + chat/attachments + multi-device message fan-out + self-device text/attachment sync + delivery/read receipts, 84 unit + 10 core instrumentation) и `:app` auth/account + 1:1 chat UI + contact QR add/my QR + safety-number QR + key-change warning + full 72h recovery + pending recovery cancel + recovery-code rotation + TOTP reset + backup passkey + passkey list/remove/rename + device rename + local chat/contact removal + clear local history + local block + support-email report link + Play Integrity nonce binding + on-prem Android Key Attestation + attachments/FCM push client (38 unit + 1 Compose UI test observed on API37, `assembleDebug`; passkey/Credential Manager, HTTPS pins и реальный backend не E2E); **attachments 4 MiB с recipient fan-out, self-device sync и per-device retry (client cap 60 chunk uploads/send) (DEV-020); text messages fan-out и self-device sync; delivery/read receipts best-effort (DEV-021); FCM push client не E2E; WS wake реализован**. SQLCipher at-rest проверен, StrongBox/physical devices нет. iOS `TesseraCore` source (50 тестов) + TesseraSession (app bootstrap/reopen/chat) + clear local history + local block + LocalContacts/conversation summaries + AuthClient (registration/login/refresh/devices/recovery/push-token) + PasskeyCeremony (ASAuthorization) + PushNotificationCoordinator (APNs) + text/attachments ChatTransport (fan-out/self-sync/receipts/per-device copies/retry) + DPoP WebSocket wake + Android/spec-compatible AttachmentCipher + Argon2id/TOTP + App Attest provider + XcodeGen app target/UI (auth/recovery/chat/settings, contact QR add/my QR, local safety-number/QR verification, new-device approval gate, passkey+TOTP step-up, account deletion with local wipe; support-email report link; 7 app unit tests; unsigned simulator tests; оба iOS CI job observed green 2027-01-01: 50 core + 7 app tests) + macOS CI job `ios-core-build` (Xcode 26.0.1, iOS Simulator; observed), без signed build/TestFlight/thumbnails/AV; локально на Windows не компилировался |
| Backend | [server/](server/) | реализованы relay и auth-core (SMS→passkey→TOTP→recovery→device, login, step-up, refresh, logout/revoke/account-delete, KMS/Twilio, auth rate limits, relay drain outbox, push service FCM/APNs, DPoP WebSocket wake, prekey bundle/OTK, device identity card, relay per-device rate limits and per-routing storage quotas, Postgres WebSocket wake bus (two-instance live relay tested), 2-code/72h recovery reset, lost-passkey/lost-TOTP recovery, SMS fallback for lost TOTP (after passkey) and lost passkey (after TOTP)); edge WAF Terraform module добавлен (не задеплоен), device attestation: Play Integrity server/Android client и App Attest server/iOS provider, one-shot token replay cache (attestation_replays, hash-only, 10 min) and Play Integrity nonce binding to the one-time ticket; не E2E, без живых Google/Apple credentials); отзыв access JWT проверяется device-status introspection (auth DB каждый запрос, relay cache 5с) |
| SDLC, CI/CD, SBOM, релизы | [docs/sdlc-and-supply-chain.md](docs/sdlc-and-supply-chain.md), [ci.yml](.github/workflows/ci.yml) | CI + CodeQL + secret scan + SBOM (server + Android) + OpenAPI/Terraform/Android gates, Android API-35 emulator instrumentation job; R8 signed pilot APK/AAB собраны и APK verified, production signing key/Play App Signing не настроены |
| SLO, мониторинг, runbooks | [docs/operations.md](docs/operations.md), [docs/runbooks.md](docs/runbooks.md) | спроектировано |
| План выхода | [docs/rollout.md](docs/rollout.md) | спроектировано |

Проверено в этом окружении: backend — 108 unit/integration tests (+2 live PostgreSQL tests: wake bus and two-instance relay), typecheck и
build; on-prem Compose — PostgreSQL 18, auth, relay, Caddy HTTPS with
internal CA, admin bootstrap/login/invite, invite API, backup/restore и
restart persistence на WSL2; federation lab — два TLS-сервера, signed resolve,
allowlist/block, rate limit, key rotation и admin fingerprints; admin UI —
system/version, accounts backup download/restore, admin reset/change password,
signing-key rotation CLI; Android `:core` — 84 JVM unit-тестов, `:app` — 38 unit-тестов,
`assembleDebug`, install/launch на API 37 emulator (fail-closed
**Configuration required** без сетевых запросов); instrumentation — **10 core
тестов, 0 failures на API 37**, включая `deleteConversation`,
`localBlocksPersistAndAreClearedWithContact` и `purgeAll` (SQLCipher,
contacts/blocks/conversation/attachment schema **v8**, v1→v8 migration без
потери сообщений; Keystore tests fail-closed) + 1 Compose UI test
(API37 локально; CI API35 observed: 10 core + 1 app instrumentation). Chat UI
покрыт Compose UI test с fake ChatBackend, но real backend/device runtime не
проверен. Не проверено: passkey/Credential Manager
E2E, Android prekey/relay/chat/WS round-trip, app runtime на physical device, signed iOS app/TestFlight/device tests
(iOS CI simulator build/tests are green, see `docs/evidence/2027-01-01-ci-green.md`),
StrongBox/physical Android devices, load/failover multi-instance relay (two-instance wake проверен), реальные
FCM/APNs credentials, packet capture, app-store и внешний аудит.

## Неподвижные принципы

1. Нет таблиц/файлов/бэкапов/логов с историей переписки на сервере.
2. Нет key escrow. Сервер не может расшифровать сообщения. Identity keys
   генерируются на устройствах, приватные ключи не покидают устройство.
3. 1:1 — только libsignal (X3DH/PQXDH + Double Ratchet) как проверенная
   реализация. Самописных протоколов и самописной криптографии нет.
4. Группы — только MLS (RFC 9420) или аналогичный стандартный протокол. В v1.0
   группы исключены из scope; см. deviation `DEV-001`. Это сделано сознательно:
   MLS-клиент и его безопасная интеграция не должны имитироваться.
5. Transport — TLS 1.3, certificate pinning, запрет HTTP, HSTS. Внутри периметра —
   mTLS. Push — только generic-сигнал без текста, отправителя и вложений.
6. Контакты не загружаются raw. В v1.0 импорт контактов отсутствует; ручное
   добавление по одному номеру. Contact discovery спроектирован, но не объявлен
   готовым; см. `DEV-002`.
7. Локальные данные — SQLCipher/Keychain/Keystore, hardware-wrapped ключи,
   автоудаление через 7 суток. Ограничения фонового выполнения ОС зафиксированы.
8. Все секреты — только в KMS/HSM/Keystore/Keychain/StrongBox/Secure Enclave.
   В репозитории нет ключей, паролей и тестовых секретов. Тесты создают
   эфемерные ключи во время выполнения.
9. Юридически значимые audit-события не содержат текста переписки, контактов,
   телефонов и push-токенов. Retention audit-логов отдельный.
10. Любое отступление фиксируется письменно: риск, причина, mitigation, срок.

## Структура

```text
docs/                 архитектура, threat model, крипта, API, retention, runbooks
openapi.yaml          контракт API v1
server/               TypeScript/Node: relay + auth + push-core + тесты (108 tests)
android/              Kotlin :core + :app auth/account/chat UI + attachments/FCM push client
ios/                  Swift package TesseraCore + XcodeGen app target TesseraApp (auth/recovery/chat/settings UI, app unit tests, unsigned simulator tests); production AUTH/pins/associated-domain/APNs/App Attest build settings и archive script добавлены; Apple team/profile, signed build/TestFlight/device tests и iOS SBOM ещё требуют внешних ресурсов
infra/                Terraform: relay DB (backup/PITR off), accounts DB (backup/PITR on, KMS, secrets), edge WAF
.github/workflows/    CI, CodeQL, secret scan, SBOM (server/Android), emulator instrumentation, OpenAPI/Terraform gates
scripts/              миграции и воспроизводимые проверки
```

## Быстрый старт для разработчика

Требования: Node.js ≥ 22, pnpm ≥ 9, PostgreSQL ≥ 16 (для production; тесты
используют PGlite), Android SDK 35/JDK 21, Xcode 26.0.1 (macOS; Swift 6.2). Docker не требуется
для unit-тестов.

```powershell
cd server
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build

cd ..\android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest --no-daemon
.\gradlew.bat :core:assembleDebugAndroidTest :app:assembleDebug --no-daemon
.\gradlew.bat :app:bundleRelease --no-daemon
.\gradlew.bat :app:androidSbom --no-daemon
```

В репозитории реализованы relay, auth и push; Android `:core`/`:app` с
auth/account/chat UI, attachments (4 MiB) и FCM push client есть (FCM не E2E/production-проверен), iOS
`TesseraCore` + `TesseraApp` (auth/recovery/chat/settings, passkey/TOTP/App Attest/APNs/attachments) есть; macOS CI build/tests observed green 2027-01-01 (50 core + 7 app, unsigned simulator), signed/TestFlight/device tests ещё нет. Relay требует настроенные
`DATABASE_URL`, `AUTH_JWKS_URL`, `AUTH_DEVICE_STATUS_URL`,
`INTERNAL_SERVICE_TOKEN` и внутренний push endpoint; auth требует KMS,
Secrets Manager, Twilio secret и `INTERNAL_SERVICE_TOKEN`. Оба сервиса не стартуют без
production-конфигурации; dev-ключи не попадают в production. Никаких
встроенных тестовых аккаунтов/токенов в production-пути нет. Auth DB и relay DB
раздельны; миграции разделены на `relay` и `accounts`.

## Что нужно до production

См. [docs/beta-readiness.md](docs/beta-readiness.md),
[docs/rollout.md](docs/rollout.md) и [docs/deviations.md](docs/deviations.md).
Коротко: развернуть edge WAF (IaC-модуль добавлен), реальные FCM/APNs проверки,
Android attachment/multi-device/self-sync E2E и signed iOS app/TestFlight/device tests,
закрыть `DEV-001..DEV-021`,
провести независимый аудит криптоинтеграции
и сервера, мобильный pentest (MASVS/MASTG), privacy review, проверить TTL и
отсутствие plaintext сетевым capture, проверить удаление на Android/iOS,
заключить договоры с SMS/push-провайдерами, настроить on-call и пройти
app-store review. Без этих шагов статус — **pre-production**, а не GA.
