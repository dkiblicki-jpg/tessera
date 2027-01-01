# Следующий этап после зелёного CI

> **Pivot 2027-01-01:** целевая модель — self-hosted per-organization, не
> глобальный cloud. Этот файл оставлен как история; актуальный план —
> [self-hosted-architecture.md](self-hosted-architecture.md).

> **Ограничение (2027-01-01):** получить Apple Developer Program и Google Play
> Console из РФ невозможно. Разделы про signed TestFlight/Play internal в этом
> файле требуют легального иностранного юрлица/партнёра. Android-only
> sideload-пилот возможен только после пересмотра Play Integrity/attestation.
> См. [distribution-constraints-rf.md](distribution-constraints-rf.md).

**Текущее состояние (2027-01-01):** remote настроен, CI зелёный: server 75/77,
iOS 50+7, Android unit + API35 instrumentation 10+1, secret-scan, SBOM,
OpenAPI, Terraform validate. Это доказывает, что код компилируется и
автотесты проходят. Это **не** доказывает, что продукт готов к beta.

**Цель следующего этапа:** получить **подписанные internal builds** (Android
Internal testing / iOS TestFlight internal) и провести internal dogfood против
**staging** с реальными провайдерами. Закрытая beta начинается только после
этого.

> Внутренние ориентиры из `rollout.md`: AGPL/legal gate — до 2027-01-31;
> beta-готовность — ориентир 2027-03-31. Это ориентиры для планирования, а не
> обещание дат. Не сокращайте security/legal gates ради даты.

## 0. Сегодня: закрыть гигиену репозитория и доступов

### 0.1 Токен

Старый PAT, который был отправлен в чат, считать скомпрометированным и
отозвать. Проверить Last used/security log. Новый PAT не присылать в чат и
хранить только в Git Credential Manager/secret manager.

### 0.2 Branch protection

GitHub → Settings → Branches → `main`:

- require a pull request before merging (для solo-режима можно разрешить
  admin merge, но проверки обязательны);
- require status checks:
  `typecheck-tests-build`, `openapi-contract`, `secret-scan`,
  `sbom`, `android-sbom`, `android-unit-release-r8`,
  `android-instrumentation`, `ios-core-build`, `ios-app-build`,
  `iac-validate (accounts-db)`, `iac-validate (relay-db)`,
  `iac-validate (edge-waf)`;
- require branches to be up to date before merging;
- block force pushes and deletion;
- include administrators (или явно зафиксировать исключение для owner).

`dependency-review` сейчас skipped: для private repo он требует GHAS/dependency
graph. Либо включить GHAS, либо не требовать этот check и отслеживать
Dependabot alerts отдельно.

### 0.3 Protected environments

Settings → Environments → создать:

- `staging` — только staging secrets, без production keys;
- `release` — signing/Apple/Play secrets, required reviewers, restrict branches
  to `main`.

Секреты signing/provider — только в этих environments или AWS Secrets Manager.

### 0.4 Dependabot/secret alerts

Включить Dependabot alerts и security updates. В репозитории уже есть
gitleaks-скан. GitHub secret scanning включается только при наличии
соответствующего продукта; не считать его включённым по умолчанию.

## 1. Запустить долгие внешние процессы сегодня

### 1.1 Apple Developer Program

1. Выбрать тип аккаунта: individual или organization (organization требует
   D-U-N-S; для юридического лица и TestFlight/App Store — обычно organization).
2. Оформить Apple Developer Program, оплатить membership, принять соглашения.
3. Получить **Team ID**.
4. В App Store Connect создать приложение с bundle id
   `com.tessera.app` (или ваш финальный bundle id; он должен совпадать с
   Android/серверными allowlist, если это единый идентификатор).
5. В Certificates, Identifiers & Profiles включить для App ID:
   - App Attest;
   - Push Notifications;
   - Associated Domains (и `webcredentials`).
6. Создать APNs Auth Key (`.p8`, Key ID) и App Store Connect API Key (Issuer ID,
   Key ID). Не коммитить, не присылать в чат.
7. Настроить agreements/tax/banking для TestFlight; без этого TestFlight может
   быть недоступен.

Документация: <https://developer.apple.com/programs/>.

### 1.2 Google Play Console

1. Создать аккаунт Google Play Console; выбрать account type (personal/organization).
2. Пройти identity verification; для organization может понадобиться D-U-N-S.
3. Создать app `com.tessera.app`, настроить Play App Signing.
4. Создать service account для Play Developer API с минимальными правами:
   - загрузка AAB / релизы;
   - чтение app details (по необходимости).
5. Ключ service account — только в secret manager (GitHub `release` environment
   или Play Console upload key). Не в репозитории.

Документация: <https://play.google.com/console/about/>.

### 1.3 AGPL/legal — не откладывать

`DEV-009` — открытый legal gate. До **любого распространения** нужно
письменное решение:

- AGPL-совместимая открытая лицензия/публикация клиента; или
- коммерческая лицензия libsignal, если юристы подтвердят; или
- замена библиотеки (не рекомендуется для beta).

Записать выбор в `docs/agpl-decision.md` и приложить legal sign-off.
Внутренний ориентир — до 2027-01-31; это не юридическая консультация.

### 1.4 Домен, регион и cloud account

Нужно выбрать и зафиксировать:

- публичный домен: `auth.<domain>`, `api.<domain>`, support/legal URL;
- AWS (или другой cloud) account и region с учётом data residency;
- account owner/SRE;
- где хранится Terraform state (S3/DynamoDB или выбранный backend) и кто имеет
  доступ.

Без выбранного домена/региона нельзя создавать WebAuthn rpId, TLS pins,
associated domain и staging.

## 2. Staging backend

### 2.1 Ресурсы

В репозитории есть Terraform-модули `accounts-db`, `relay-db`, `edge-waf`.
**VPC, ALB, compute/runtime, DNS/TLS и deployment pipeline в них не входят.**
Их нужно создать/добавить в IaC.

Минимальный staging:

- VPC, private subnets, security groups;
- public ALB + TLS certificate/DNS;
- compute для auth/relay/push (ECS/EKS/EC2/ваш runtime) с health checks;
- RDS PostgreSQL:
  - accounts DB: backup retention 7–35 дней, final snapshot, deletion
    protection, KMS;
  - relay DB: `backup_retention_period=0`, `skip_final_snapshot=true`, без
    PITR/snapshot/export; проверить `terraform plan`;
- KMS keys: field encryption, HMAC, ES256 signing, RDS storage;
- Secrets Manager: Twilio, Play Integrity, FCM, APNs, signing/credentials;
- WAF к ALB; `/internal/*` не публиковать;
- логи/метрики/алерты без plaintext/контента.

### 2.2 Terraform

```powershell
cd C:\Projects\messendger\infra\terraform\relay-db
terraform init
terraform plan
```

Повторить для `accounts-db` и `edge-waf`. Для apply нужен non-production
account и remote state/locking. Не коммитить state/secrets. Проверить, что в
плане relay нет backup/PITR/final snapshot.

### 2.3 Деплой сервисов

Использовать `server/.env.example`; ключевые группы:

- relay: `DATABASE_URL` (relay DB), `AUTH_JWKS_URL`,
  `AUTH_DEVICE_STATUS_URL`, `INTERNAL_SERVICE_TOKEN`,
  `AUTH_ISSUER/AUDIENCE`, `PUBLIC_ORIGIN`, `PUSH_WAKE_URL`;
- auth: `DATABASE_URL` (accounts DB, отдельно), `AWS_REGION`,
  `KMS_ACCOUNT_ENCRYPTION_KEY_ID`, `KMS_HMAC_KEY_ID`,
  `KMS_SIGNING_KEY_ID`, `TWILIO_SECRET_ARN`,
  `PLAY_INTEGRITY_SECRET_ARN`, `PLAY_INTEGRITY_PACKAGE_NAME`,
  `APP_ATTEST_BUNDLE_ID`, `APP_ATTEST_TEAM_ID`,
  `RELAY_INTERNAL_DRAIN_URL`, `INTERNAL_SERVICE_TOKEN`,
  `AUTH_RP_ID`, `AUTH_RP_NAME`, `AUTH_EXPECTED_ORIGIN`,
  `AUTH_PUBLIC_ORIGIN`, `AUTH_ISSUER`, `AUTH_AUDIENCE`;
- push: `DATABASE_URL` (accounts DB), `AWS_REGION`,
  `KMS_ACCOUNT_ENCRYPTION_KEY_ID`, `FCM_SECRET_ARN`, `APNS_SECRET_ARN`.

Не смешивать accounts/relay DB. `PUSH_WAKE_URL` заканчивается на
`/internal/push/wake`; `/internal/auth/device-status` и `/internal/relay/drain`
не публикуются наружу.

### 2.4 Проверка staging

- migrations applied (accounts 001–006; relay);
- `/health` (или эквивалент) auth/relay/push;
- domain/TLS, два SPKI pins;
- auth JWKS доступен relay;
- relay device-status introspection работает и fail-closed;
- relay wake bus (LISTEN/NOTIFY) на двух инстансах;
- relay backup/PITR off;
- `/internal/*` недоступен с публичной сети;
- никаких secret/plaintext в логах.

## 3. Провайдеры

Создать staging-значения и проверить каждую интеграцию на реальном устройстве:

- **Twilio**: `{accountSid, authToken, from}` в Secrets Manager; SMS start/verify;
  проверить ограничения страны/региона.
- **Firebase/FCM**: Android app `com.tessera.app`; public build values
  `FCM_PROJECT_ID`, `FCM_APPLICATION_ID`, `FCM_API_KEY`, `FCM_SENDER_ID`;
  service account JSON `{projectId, clientEmail, privateKey}` в
  `FCM_SECRET_ARN`.
- **Play Integrity**: GCP project, service account JSON
  `{client_email, private_key}`; `PLAY_INTEGRITY_PACKAGE_NAME`;
  `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER` на Android; реальный verdict с
  Play-устройства.
- **APNs**: `.p8` key; `{teamId, keyId, privateKey, topic, host}` в
  `APNS_SECRET_ARN`; push на реальном iPhone.
- **App Attest**: `APP_ATTEST_BUNDLE_ID`, `APP_ATTEST_TEAM_ID`;
  `APP_ATTEST_ALLOW_DEVELOPMENT=true` только для dev. Проверка на реальном
  устройстве.
- **Associated Domains**: `https://<auth-domain>/.well-known/apple-app-site-association`
  с `appID: <TEAM_ID>.com.tessera.app`, webcredentials.
- **Play App Signing / upload key** — см. следующий раздел.

## 4. Подписанные internal builds

### 4.1 Android

1. Сгенерировать upload keystore на доверенной машине:
   ```powershell
   keytool -genkeypair -v -keystore upload.jks -alias upload `
     -keyalg RSA -keysize 2048 -validity 10000
   ```
2. Загрузить keystore/пароли в secret manager; в GitHub `release` environment
   добавить `TESSERA_RELEASE_STORE_FILE`, `TESSERA_RELEASE_STORE_PASSWORD`,
   `TESSERA_RELEASE_KEY_ALIAS`, `TESSERA_RELEASE_KEY_PASSWORD`. Не коммитить
   `.jks`.
3. Play Console: enroll Play App Signing; загрузить signed AAB в Internal
   testing.
4. Для CI-загрузки: service account Play Developer API + token.
5. Проверить:
   - `jarsigner -verify`/Play accepts AAB;
   - установка из Internal testing на реальный телефон;
   - Play Integrity request/verdict;
   - FCM token + generic wake.

### 4.2 iOS

1. В `ios/project.yml`/Xcode установить `DEVELOPMENT_TEAM=<TEAM_ID>`; выбрать
   distribution signing.
2. Создать/установить distribution certificate + provisioning profiles для
   bundle id; для TestFlight — App Store distribution.
3. При необходимости использовать App Store Connect API key для
   `xcodebuild -allowProvisioningUpdates`.
4. `xcodegen generate`; archive; upload to TestFlight.
5. Проверить на реальном устройстве:
   - passkey + TOTP + new-device approval;
   - App Attest attestation/key registration;
   - APNs token/push;
   - Secure Enclave DPoP key (DPoP public key 65 bytes);
   - associated domain/WebAuthn;
   - attachments/chat/WS wake/retention.

### 4.3 CI release workflow

Текущий CI подписывает **ничего**. После готовности секретов нужен отдельный
`release` workflow, который:

- запускается только вручную (`workflow_dispatch`) из protected environment;
- получает signing/Apple/Play secrets только из `release`;
- собирает signed AAB / IPA;
- не печатает секреты в логах;
- загружает artifacts/TestFlight/Play internal с ручным подтверждением;
- не запускается на каждый push.

Я могу добавить этот workflow после того, как ты назовёшь имена секретов и
способ загрузки (Play API/TestFlight). Значения секретов присылать нельзя.

## 5. Internal dogfood (4–6 недель по rollout)

Только сотрудники/доверенные тестировщики. Отдельная staging-среда и домен.
Сценарии:

- установка signed Android/iOS internal build;
- регистрация passkey+TOTP, вход, new-device approval;
- 1:1 текст, вложение, delivery/read receipts;
- push wake на Android/iOS;
- recovery (lost passkey/TOTP, 72h, cancel);
- device revoke/revoke-all, logout;
- локальный block/report link;
- account deletion + local wipe;
- TTL 7 дней, purge, SQLCipher at-rest;
- отсутствие plaintext в relay/логах/БД;
- crash-free, push/auth metrics.

Критерии выхода — no P0/P1, TTL 100%, backup relay off, crash-free ≥99.5%
(см. `rollout.md`). Только после этого — closed beta.

## 6. Закрытая beta и соответствие

До расширения на внешних тестировщиков:

- privacy policy, Data Safety/App Privacy labels, DPIA, DPA;
- AGPL-решение и публикация/лицензия;
- crypto review, mobile pentest (MASVS/MASTG), infra review;
- NDA/opt-in, support channel, on-call, incident/rollback drill;
- Play internal/closed track и TestFlight external (если нужен) — с учётом
  review-процессов;
- runbook доступа к signing/play/apple аккаунтам (break-glass, 2 человека).

## 7. Что делать прямо сейчас (первые три действия)

1. Отозвать старый PAT; включить branch protection и создать
   environments `staging`/`release`.
2. Запустить Apple Developer + Google Play enrollment и legal review по AGPL.
3. Создать AWS staging/domain/region (или сообщить выбранные) и начать
   Terraform plan. Параллельно выбрать владельца signing/Play.

## 8. Что нужно от тебя, чтобы я продолжил

Без секретов в чате:

- remote URL (уже есть) и подтверждение, что branch protection/environments
  настроены;
- выбранный домен/регион/cloud;
- какие Apple/Google/cloud/Twilio аккаунты созданы;
- **имена** секретов (не значения);
- решение по AGPL и владелец privacy/legal;
- выбранный способ загрузки: Play Developer API и TestFlight/ASC API.

После этого следующий практический шаг — staging deploy + release workflow, а
затем signed internal builds. До этого момента нельзя честно называть продукт
beta-ready.
