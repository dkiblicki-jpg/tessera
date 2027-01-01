# Android-only internal dogfood on Google Cloud

> **Superseded (2027-01-01):** концепция изменена на self-hosted per-organization.
> Глобальный GCP staging для сервера больше не является целевой архитектурой;
> см. [self-hosted-architecture.md](self-hosted-architecture.md). Этот файл
> оставлен как история предыдущего плана и для вендорского CI/сайта, не для
> деплоя сервера заказчика.

Дата: 2027-01-01. Это рабочий план после решений владельца:

- Google Cloud/Firebase — доступны;
- AWS и Twilio — недоступны;
- Android-only internal dogfood без iOS/Play — приемлем;
- легального иностранного юрлица/партнёра для Apple/Play нет;
- домен — `tesseramsg.com`.

Следствие: **iOS native beta и Google Play невозможны в текущей конфигурации**.
Работаем как Android-only internal pilot на GCP, без TestFlight/Play, с прямым
APK и заменой Play Integrity/App Attest. Это не production-ready и не
полноценная beta.

## 1. Целевая конфигурация

| Компонент | Решение |
|---|---|
| Cloud | Google Cloud + Firebase (FCM) |
| Auth | `https://auth.tesseramsg.com` |
| Relay | `https://api.tesseramsg.com` |
| WebAuthn rpId | `auth.tesseramsg.com` |
| Android | signed APK, sideload, no Play |
| Android attestation | Android Key Attestation (TEE/StrongBox) instead of Play Integrity |
| iOS | только simulator CI; no TestFlight/App Attest/APNs |
| iOS package/App Attest | не требовать на сервере для Android-only |
| SMS | **не решено**; Twilio недоступен |
| Database | Cloud SQL for PostgreSQL (accounts + relay separate) or self-managed relay if no-backup cannot be guaranteed |
| Secrets | Secret Manager |
| Keys | Cloud KMS |
| Edge | External HTTPS LB + Cloud Armor + Cloud DNS + managed cert |
| Push | FCM (Google Play services devices); no iOS APNs |
| CI/CD | GitHub Actions + Workload Identity Federation; no long-lived GCP keys |
| APK storage | Private Cloud Storage/artifact; signed URLs or private repo |

Домен:

- `auth.tesseramsg.com` — auth/public WebAuthn origin;
- `api.tesseramsg.com` — relay public origin;
- `support@tesseramsg.com` — support mailbox (создать);
- `https://auth.tesseramsg.com/.well-known/assetlinks.json` — Digital Asset
  Links для Android passkey; `sha256_cert_fingerprints` должен содержать
  SHA-256 signing certificate release APK.

### Android passkeys: native origin

Credential Manager передаёт `clientDataJSON.origin` в формате
`android:apk-key-hash:<base64url(SHA-256 signing certificate)>`, а не
`https://auth.tesseramsg.com`. Текущий сервер принимает только один
`AUTH_EXPECTED_ORIGIN`; для Android-only pilot нужно:

- принимать HTTPS origin **и** Android native origin для release/debug
  signing certificates;
- добавить конфиг вроде `AUTH_ADDITIONAL_ORIGINS` и передавать массив в
  `verifyRegistrationResponse`/`verifyAuthenticationResponse`;
- разместить `assetlinks.json` с package `com.tessera.app` и fingerprint;
- проверить ceremony на реальном устройстве с release APK.

Без этого passkey-регистрация/вход на Android пройдут UI, но сервер отклонит
ответ. Это отдельный work package и acceptance criterion.

## 2. Что нужно заменить

### AWS → Google Cloud

- `@aws-sdk/client-kms` → Cloud KMS adapter: encrypt/decrypt, HMAC, ES256
  signing/verification (field encryption, key IDs, AAD).
- Secrets Manager → Secret Manager: Twilio/Play Integrity/FCM/APNs secrets
  (Twilio/Play/APNs фактически не используются в Android-only pilot).
- Terraform AWS modules (`accounts-db`, `relay-db`, `edge-waf`) → GCP modules:
  Cloud Run/GKE, Cloud SQL, KMS, Secret Manager, Artifact Registry, Cloud
  Armor, Cloud DNS/LB.
- RDS → Cloud SQL. Проверить, что для relay можно полностью отключить
  automated backups/PITR; если нельзя — self-managed PostgreSQL на GCE без
  backup/PITR, иначе нарушается инвариант relay.
- `aws-region`, `KMS_*`, `*_SECRET_ARN` env → GCP project/region/key/secret
  identifiers. Не коммитить secret values.

### Twilio → ?

Нужно решение до запуска auth:

1. локальный SMS-провайдер (например, доступный в РФ) — нужен adapter;
2. Firebase Phone Auth — отдельная интеграция, зависит от Firebase Auth/SMS
   квот и Play Integrity/recaptcha; не считать простой заменой Twilio;
3. invite-only / без SMS для internal dogfood — нужен отдельный invite flow и
   пересмотр recovery-модели.

Пока SMS не решён, текущая регистрация по phone и lost-TOTP/lost-passkey
fallback работать не будут. Это **gate**, а не настройка.

### Play Integrity → Android Key Attestation

- Удалить Play Integrity как обязательный gate для Android-only pilot.
- Реализовать Key Attestation:
  - Android Keystore P-256 key с server challenge;
  - attestation certificate chain;
  - проверка цепочки до Google Hardware Attestation Root;
  - привязка challenge/package/signing certificate;
  - проверка security level/boot state/device lock;
  - одноразовый replay cache.
- Не отключать attestation в production; для pilot использовать Key
  Attestation. Internal-only dev bypass — только как временный стенд с явным
  владельцем/сроком, не beta.

### App Attest/APNs

- iOS больше не цель для Android-only pilot.
- `auth-main` не должен требовать App Attest/Apple config, если iOS отключён.
- FCM — Android; на устройствах без Google Play services его не будет; это
  отдельное ограничение пилота.

## 3. Work packages

1. **GCP foundation**: project, billing, APIs, IAM, Secret Manager, KMS,
   Artifact Registry, Cloud SQL, LB/Cloud Armor/DNS, Firebase project.
2. **Server port**: GCP KMS/Secret adapters, env config, remove AWS runtime
   requirement, optional iOS verifier, Cloud SQL connections.
3. **Android Key Attestation**: server verifier + Android provider + tests.
4. **Android passkey native origin/assetlinks**: accept `android:apk-key-hash`,
   serve assetlinks, test release signature.
5. **SMS decision/implementation**: provider adapter or invite-only; current
   Twilio flow cannot start.
6. **Signed direct APK**: release keystore, Gradle signing, protected CI
   workflow, checksums, private distribution.
7. **Staging + dogfood**: deploy auth/relay/push, domain/TLS/pins, FCM, asset
   links, end-to-end device tests.

## 4. Immediate steps (owner)

1. Создать/указать GCP project (staging), billing, region.
   Рекомендуемый staging region: `europe-west3` (Frankfurt) или
   `europe-central2` (Warsaw) — выбрать с учётом latency/legal/data residency.
2. Включить APIs: Cloud Run, Cloud SQL, Cloud KMS, Secret Manager, Artifact
   Registry, Cloud Build, Cloud DNS, Certificate Manager, Cloud Armor,
   Firebase Management, FCM.
3. Создать Firebase project и Android app `com.tessera.app`; получить public
   `FCM_*` values (не считать их секретами, но не смешивать с signing keys).
4. Создать DNS-записи `auth`, `api`, `support` для `tesseramsg.com` после
   создания LB/Cloud Run mapping.
5. Создать service accounts с минимальными IAM roles и Workload Identity
   Federation для GitHub Actions; не создавать долгоживущие JSON keys.
6. Выбрать SMS-вариант: локальный провайдер / Firebase Phone Auth /
   invite-only для пилота.
7. Создать support mailbox `support@tesseramsg.com`.
8. Юридически проверить data residency/152-ФЗ (если целевой рынок РФ) и
   AGPL/распространение APK. Это не заменяется настройкой GCP.

## 5. Acceptance criteria for internal pilot

- Подписанный release APK установлен на 2+ реальных Android-устройствах с
  Google Play services.
- auth/relay/push работают на staging `auth.tesseramsg.com`/
  `api.tesseramsg.com`; TLS pins и WebAuthn origin корректны.
- Android Key Attestation проходит на реальном устройстве; replay отклоняется.
- Passkey + TOTP + new-device approval работают; Android native origin
  принимается сервером, assetlinks соответствует release-подписи.
- 1:1 текст/вложение, FCM wake, recovery, revoke, account delete/local wipe
  проверены.
- Relay DB не имеет backup/PITR; accounts DB имеет backup/PITR.
- `/internal/*` недоступен публично.
- Нет plaintext/контента/секретов в логах и БД relay.
- Документированы ограничения: Android-only, no Play/iOS, sideload, FCM
  только GMS, SMS-режим, attestation limitations.
- AGPL/privacy/legal решения до любого внешнего распространения.

## 6. Что нужно от владельца

- GCP project ID и region (staging).
- Выбор SMS-варианта.
- Подтверждение target market/data residency (РФ или international).
- DNS-доступ к `tesseramsg.com` (или кто вносит записи).
- Имена секретов/сервисных аккаунтов (не значения).
- Юридическое решение по AGPL до внешнего APK.

После этих входов можно начинать GCP-порт и Android Key Attestation. До этого
нельзя честно утверждать, что auth/relay staging готовы.
