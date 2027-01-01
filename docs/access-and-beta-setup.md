# Как закрыть внешние beta-блокеры — пошаговая инструкция

> **Исторический документ (pivot 2027-01-01):** целевая модель теперь
> self-hosted per-organization, не глобальный cloud. Части про AWS/Twilio/
> Apple/Play как обязательные глобальные сервисы устарели; актуальная
> архитектура — [self-hosted-architecture.md](self-hosted-architecture.md).

> Это операционная инструкция для владельца проекта. Не вставляйте реальные
> секреты в чат, issue, коммиты или `.env` в репозитории. Используйте GitHub
> Actions secrets, AWS Secrets Manager или другой agreed secret manager.
> Все значения ниже — примеры/шаблоны.

Порядок важен: сначала repo/CI и Apple/Android accounts, затем staging и
провайдеры, затем legal/audit. Пока нет первого шага, остальные нельзя
проверить на реальных сборках.

## 0. Что уже есть в репозитории

- Git-репозиторий с коммитами; remote не настроен.
- CI: `.github/workflows/ci.yml` (server, OpenAPI, secret scan, Terraform
  validate, SBOM, Android unit/instrumentation, iOS core/app).
- Release signing hook Android: `TESSERA_RELEASE_*`; iOS: XcodeGen target,
  TestFlight ещё не настроен.
- Server env: [server/.env.example](../server/.env.example).
- Android/iOS конфигурация и Store checklist: [store-readiness.md](store-readiness.md).
- Полный список внешних входов: [beta-readiness.md](beta-readiness.md).

## 1. Git remote и CI (сделать первым)

### 1.1 Создать репозиторий

1. Создайте **private** GitHub (или GitLab) repository, например
   `tessera`.
2. На машине с репозиторием:

```powershell
cd C:\Projects\messendger
git remote add origin <REMOTE_URL>
git push -u origin main
```

Если remote уже существует, проверьте `git remote -v` и не перезаписывайте
чужую историю.

3. В GitHub включите Actions. Для приватного репозитория macOS minutes
   расходуются из платного/включённого quota; проверьте billing.
4. В Settings → Branches включите protection для `main`: required checks
   `typecheck-tests-build`, `openapi-contract`, `secret-scan`, `iac-validate`,
   `android-unit-release-r8`, `ios-core-build`, `ios-app-build` (по мере
   стабилизации).
5. Создайте Environment `beta` (и `release` для signing) с required reviewers.
   Секреты signing/credentials кладите только в эти environments.

### 1.2 Первый прогон

После push откройте Actions и запустите `ci` на `main` (или создайте PR).
Первый прогон уже observed green 2027-01-01: server 75/77, iOS 50+7,
Android unit + API35 instrumentation 10+1, SBOM/IaC/secret-scan/OpenAPI.
Дальнейшие изменения должны сохранять этот gate.

- `ios-core-build` и `ios-app-build` — Xcode 26.0.1 simulator, unsigned; signed
  TestFlight/device tests всё ещё требуют Apple account.
- `android-instrumentation` проверяет API-35 через KVM-emulator.
- `iac-validate` проверяет Terraform modules.
- `sbom`/`android-sbom` дают официальные SBOM.

Секреты для обычного CI не нужны. Текущий CI **не подписывает** release;
подпись появится только после настройки секретов и release workflow.

### 1.3 Что должно быть в GitHub Secrets

Только после того, как значения созданы:

| Secret | Назначение |
|---|---|
| `TESSERA_RELEASE_STORE_FILE` | путь/файл upload keystore в runner |
| `TESSERA_RELEASE_STORE_PASSWORD` | пароль keystore |
| `TESSERA_RELEASE_KEY_ALIAS` | alias upload key |
| `TESSERA_RELEASE_KEY_PASSWORD` | пароль ключа |
| `AUTH_BASE_URL`, `AUTH_TLS_PINS` | публичный auth URL и два SPKI pins |
| `FCM_PROJECT_ID`, `FCM_APPLICATION_ID`, `FCM_API_KEY`, `FCM_SENDER_ID` | FCM client config |
| `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER` | Play Integrity project |
| `SUPPORT_EMAIL` | support mailbox для Report abuse |
| Apple signing secrets (когда выбран способ) | Team ID, ASC API key, сертификаты/profiles |
| `TESSERA_AUTH_BASE_URL`, `TESSERA_TLS_PINS` | iOS config |

Для Apple CI-подписи нужен выбранный способ: App Store Connect API key
(issuer/key id/private key), distribution certificate/provisioning profile,
либо Xcode automatic signing с `DEVELOPMENT_TEAM` и доступом к Apple
account. Без этого `ios-app-build` остаётся unsigned simulator build.

## 2. Apple Developer и TestFlight

1. Оформите Apple Developer Program для legal entity; получите **Team ID**.
2. В Certificates, Identifiers & Profiles создайте App ID
   `com.tessera.app` и включите:
   - App Attest (`com.apple.developer.devicecheck.appattest-environment`);
   - Associated Domains;
   - Push Notifications.
3. Создайте App Store Connect app (bundle id `com.tessera.app`, SKU/name).
4. В `ios/project.yml`/Xcode установите `DEVELOPMENT_TEAM=<TEAM_ID>`;
   выберите distribution signing. Для beta может использоваться
   `aps-environment: development` и App Attest development environment;
   для production/TestFlight их нужно переключить/подготовить.
5. Associated Domain:
   - `AUTH_RP_ID` и WebAuthn origin должны совпадать с реальным доменом,
     например `auth.example.com`;
   - разместите `https://<auth-domain>/.well-known/apple-app-site-association`
     с `appID: <TEAM_ID>.com.tessera.app` и webcredentials;
   - в `project.yml` entitlement замените `webcredentials:auth.tessera.example`
     на реальный домен.
6. APNs: создайте `.p8` Auth Key (Key ID/Team ID), сохраните в AWS Secrets
   Manager под `APNS_SECRET_ARN` в формате, который читает
   `server/src/push/main.ts`:
   ```json
   {"teamId":"<TEAM>","keyId":"<KEY>","privateKey":"-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----","topic":"com.tessera.app","host":"api.push.apple.com"}
   ```
7. App Attest: на реальном устройстве проверьте attestation/key registration;
   серверу нужны `APP_ATTEST_BUNDLE_ID`, `APP_ATTEST_TEAM_ID`;
   `APP_ATTEST_ALLOW_DEVELOPMENT=true` только для dev.
8. Сборка: `xcodegen generate`; `xcodebuild archive`/TestFlight upload.
   После предоставления Apple credentials это можно автоматизировать в
   защищённом release workflow.

## 3. Android signing и Google Play

1. Сгенерируйте upload keystore **на доверенной машине**:

```powershell
keytool -genkeypair -v -keystore upload.jks -alias upload `
  -keyalg RSA -keysize 2048 -validity 10000
```

2. Загрузите keystore/пароли в secret manager; добавьте в protected GitHub
   environment как `TESSERA_RELEASE_*`. Не коммитьте `.jks`.
3. Создайте Play Console app `com.tessera.app`; enroll Play App Signing.
4. Загрузите первый signed AAB в Internal testing, затем Closed testing.
5. Для автоматизации создайте Play Developer API service account с доступом к
   app; формат ключа держите в secret manager.
6. Play Integrity:
   - Google Cloud project: включите Play Integrity API;
   - создайте service account с role, достаточной для Play Integrity
     verdict verification; скачайте JSON key;
   - положите JSON в secret manager как `PLAY_INTEGRITY_SECRET_ARN` с полями
     `client_email`, `private_key` (сервер читает только их);
   - в Play Console свяжите project;
   - в Android `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER` (public value);
   - сервер: `PLAY_INTEGRITY_PACKAGE_NAME=com.tessera.app`.
7. Firebase/FCM:
   - создайте Firebase project; Android app `com.tessera.app`;
   - заполните public build-time `FCM_PROJECT_ID`, `FCM_APPLICATION_ID`,
     `FCM_API_KEY`, `FCM_SENDER_ID` (repo не требует `google-services.json`);
   - FCM service account JSON в Secret Manager `FCM_SECRET_ARN` с
     `projectId`, `clientEmail`, `privateKey`.
8. Play Data Safety/listing: заполните по
   [data-safety.md](data-safety.md) и [store-readiness.md](store-readiness.md).

## 4. Twilio / SMS

1. Создайте Twilio account, получите sender number; проверьте требования
   страны/региона.
2. Положите в AWS Secrets Manager `TWILIO_SECRET_ARN`:
   ```json
   {"accountSid":"<SID>","authToken":"<TOKEN>","from":"+<E164>"}
   ```
3. Сервер: `aws-region`, `TWILIO_SECRET_ARN`; `AUTH_RP_*` и `AUTH_EXPECTED_ORIGIN`
   должны соответствовать реальному домену.
4. Проверьте SMS на staging; не используйте реальные личные номера в тестах.

## 5. Cloud, KMS, БД, staging

### 5.1 Ресурсы, которые нужно создать

Terraform в репозитории содержит только `accounts-db`, `relay-db` и
`edge-waf`. VPC, ALB, compute runtime, DNS/TLS и service mesh в него **не
входят**; их нужно создать в выбранном AWS account/region (или добавить IaC).

Нужны:

- VPC/private subnets/security groups, public ALB, TLS certificate/DNS;
- compute для auth/relay/push (ECS/EKS/EC2/your platform) и deployment
  pipeline;
- RDS PostgreSQL:
  - accounts DB: backup retention 7–35 дней, final snapshot, deletion
    protection, KMS;
  - relay DB: **backup_retention_period=0, skip_final_snapshot=true**, no
    PITR/snapshot/export; проверять `terraform plan`;
- KMS keys: field encryption, HMAC, ES256 signing, RDS storage;
- Secrets Manager: Twilio, Play Integrity, FCM, APNs, signing/credentials;
- WAF: применить `edge-waf` к ALB; `/internal/*` не публиковать;
- observability/on-call (см. [operations.md](operations.md), [runbooks.md](runbooks.md)).

### 5.2 Terraform

```powershell
cd infra/terraform/relay-db
terraform init
terraform plan
```

Повторить для `accounts-db` и `edge-waf`. Для apply нужен non-production
account + remote state/locking; не коммитьте state/secrets. Проверьте, что
relay plan показывает backup retention 0.

### 5.3 Server environment

Используйте [server/.env.example](../server/.env.example). Ключевые группы:

- relay: `DATABASE_URL`, `AUTH_JWKS_URL`, `AUTH_DEVICE_STATUS_URL`,
  `INTERNAL_SERVICE_TOKEN`, `AUTH_ISSUER/AUDIENCE`, `PUBLIC_ORIGIN`,
  `PUSH_WAKE_URL` (должен заканчиваться на `/internal/push/wake`);
- auth: `DATABASE_URL` (accounts DB, отдельно от relay), `AWS_REGION`,
  `KMS_ACCOUNT_ENCRYPTION_KEY_ID`, `KMS_HMAC_KEY_ID`, `KMS_SIGNING_KEY_ID`,
  `TWILIO_SECRET_ARN`, `PLAY_INTEGRITY_SECRET_ARN`,
  `PLAY_INTEGRITY_PACKAGE_NAME`, `APP_ATTEST_BUNDLE_ID`,
  `APP_ATTEST_TEAM_ID`, `APP_ATTEST_ALLOW_DEVELOPMENT`,
  `RELAY_INTERNAL_DRAIN_URL`, `INTERNAL_SERVICE_TOKEN`, `AUTH_RP_ID`,
  `AUTH_RP_NAME`, `AUTH_EXPECTED_ORIGIN`, `AUTH_PUBLIC_ORIGIN`, `AUTH_ISSUER`,
  `AUTH_AUDIENCE`;
- push: `DATABASE_URL` (accounts DB), `AWS_REGION`,
  `KMS_ACCOUNT_ENCRYPTION_KEY_ID`, `FCM_SECRET_ARN`, `APNS_SECRET_ARN`.

Не смешивайте accounts и relay DB. У relay не должно быть backup/PITR.

### 5.4 Домен и TLS pins

1. Выберите реальные `auth.<domain>` и `api.<domain>`.
2. Настройте DNS/TLS; получите **два** SPKI pins (current + backup).
3. `AUTH_RP_ID`, `AUTH_EXPECTED_ORIGIN`, `AUTH_PUBLIC_ORIGIN`,
   `AUTH_ISSUER` должны согласоваться; WebAuthn origin = реальный HTTPS origin.
4. Android: `AUTH_BASE_URL`, `AUTH_TLS_PINS`; iOS: `TesseraAuthBaseURL`,
   `TesseraTLSPins`, associated domain и App Attest.
5. Проверьте pinning/MITM fail-closed на реальном устройстве.

## 6. Legal / privacy / AGPL

1. Product+Legal выбирают **AGPL-модель**:
   - открытый AGPL-совместимый клиент; или
   - коммерческая лицензия libsignal (если юристы подтвердят возможность);
   - замена libsignal (не рекомендуется для beta).
   Запишите решение в [agpl-decision.md](agpl-decision.md) и `DEV-009`.
2. Заполните privacy policy: legal entity, address, contacts, region,
   subprocessors, retention, DPO/representative. Черновик:
   [privacy-policy-draft.md](privacy-policy-draft.md).
3. Утвердите App Privacy/Data Safety по [data-safety.md](data-safety.md).
4. Оформите DPIA, DPA с провайдерами, возрастную политику и store metadata.
5. Опубликуйте privacy URL и support URL (реальные домены).

## 7. Аудиты и beta-операции

1. Выберите подрядчиков: crypto/protocol review, Android/iOS pentest
   MASVS/MASTG, infra review. Передайте [audit-readiness.md](audit-readiness.md)
   и доступ к staging без production keys.
2. Назначьте Release Manager, Security, SRE/on-call, Privacy/Legal.
3. Соберите closed-beta cohort (200–1000), NDA/opt-in, support mailbox,
   incident/rollback drill.
4. После устранения findings — signed TestFlight/Play internal → closed beta.

## 8. Быстрый порядок действий

1. Private Git remote + push + Actions.
2. Apple Developer/TestFlight + Android upload key/Play Console.
3. Staging cloud/KMS/domain + FCM/APNs/Play Integrity/App Attest/Twilio.
4. Run CI; исправить iOS compile/test errors; signed internal builds.
5. AGPL/privacy decisions; audits.
6. Beta testers/on-call; закрыть exit criteria.

## 9. Что прислать мне

Без секретов в чате:

- remote URL (или подтверждение, что репозиторий запушен);
- какие Apple/Android/cloud/provider accounts уже созданы;
- ссылки на созданные secret names (не значения);
- выбранный регион/домен/rpId;
- решение по AGPL и privacy-владельцу;
- выбранных аудиторов и beta-owner.

После этого я могу прогнать CI, исправить реальные ошибки и подготовить
release workflow/signing automation. Без этих входов дальнейшая локальная
работа не снимает beta-блокеры.
