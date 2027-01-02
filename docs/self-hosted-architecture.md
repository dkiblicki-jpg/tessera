# Переход на self-hosted per-organization

Статус: **проектное изменение, 2027-01-01**. Прежняя модель «один глобальный
сервис в облаке» заменяется на **отдельное серверное окружение у каждой
организации**. Клиенты подключаются к серверу своей организации; глобального
сервера / глобального relay / глобального accounts-сервиса нет.

> **Решения владельца (2027-01-01):** cross-org messaging — **да**; один
> universal APK; deployment — single-node Docker Compose (HA позже); домен и
> TLS заказчика; iOS-поставка — нет (Apple-аккаунтов нет); SMS/push — без них
> на pilot; KMS — локальный master-key file; admin UI — **нужен**. Детальный
> дизайн федерации: [federation-architecture.md](federation-architecture.md).

Это не изменение настройки, а архитектурный pivot. Он снимает часть внешних
блокеров (AWS/GCP/Twilio/Play как обязательные глобальные зависимости), но
добавляет on-prem packaging, администрирование, доставку обновлений и
per-org key/TLS management. iOS distribution при этом **не решается**: для
TestFlight/App Store всё ещё нужен Apple Developer Program.

## 1. Новая топология

```text
Организация A                         Организация B
┌─────────────────────────┐           ┌─────────────────────────┐
│ Messenger host A        │           │ Messenger host B        │
│ reverse proxy/TLS       │           │ reverse proxy/TLS       │
│ auth + relay + push     │           │ auth + relay + push     │
│ PostgreSQL accounts     │           │ PostgreSQL accounts     │
│ PostgreSQL relay        │           │ PostgreSQL relay        │
│ local KMS/HSM + secrets │           │ local KMS/HSM + secrets │
│ admin/backup/upgrades   │           │ admin/backup/upgrades   │
└───────────┬─────────────┘           └───────────┬─────────────┘
            │ HTTPS                                   │ HTTPS
      Android/iOS clients                     Android/iOS clients
```

Вендорский `tesseramsg.com` — это сайт/документация/канал обновлений и
подписи APK, не сервер переписки. Сервер организации живёт на домене
организации (например `messenger.example.org`) или на выделенном ей
поддомене.

### Важно: текущий Android-клиент использует один base URL

Сейчас `TesseraAuthClient` и `RelayClient` в приложении используют один
`AUTH_BASE_URL`; auth и relay не имеют отдельных runtime URL. Для on-prem
проще всего:

- один публичный origin организации, например
  `https://messenger.example.org`;
- reverse proxy маршрутизирует `/v1/relay/*` в relay, остальные `/v1/*` — в
  auth;
- `AUTH_PUBLIC_ORIGIN`, `PUBLIC_ORIGIN`, `AUTH_RP_ID`, `AUTH_EXPECTED_ORIGIN`
  берутся от этого origin;
- JWKS: `https://messenger.example.org/.well-known/jwks.json`.

Если нужны отдельные `auth.` и `api.` хосты, сначала нужно расширить
клиентскую модель конфигурации (два URL, два pin sets), а не только сервер.

## 2. Что меняется по сравнению с глобальным сервисом

| Область | Было | Станет |
|---|---|---|
| Аккаунты | один auth-сервис | отдельная account DB и auth на организацию |
| Relay | один глобальный | отдельный relay на организацию |
| Домен | `tesseramsg.com` / фиксированный | домен организации; `tesseramsg.com` — вендорский сайт |
| WebAuthn rpId | один | rpId = домен конкретной организации |
| TLS pins | фиксированные в BuildConfig | per-org, выдаются при enrollment, поддерживают ротацию |
| KMS | AWS/GCP KMS | локальный KMS/HSM организации или customer KMS |
| Secrets | облачный secret manager | Docker/systemd secrets, файлы с restrictive ACL, Vault/HSM |
| SMS | Twilio | локальный SMS-провайдер организации или invite-only |
| Push | общий FCM/APNs | **без push на pilot**; WebSocket/foreground/pull; FCM/APNs — позже, отдельно |
| Attestation | Play Integrity/App Attest | Android Key Attestation + enrollment policy; App Attest только если есть Apple |
| App config | BuildConfig, один сервер | runtime onboarding: server URL + invite + org + TLS pin |
| Distribution | Play/TestFlight | **Android: один vendor-signed APK/MDM; iOS не поставляется** |
| Admin | нет | **web admin UI обязателен**; bootstrap, приглашения, пользователи, federation, backup/restore, updates |
| Federation | не было | **обязательна**: cross-org через federation; pilot — allowlist |
| Support | центральный | per-org support bundle/diagnostics без центрального доступа к данным |

## 3. Клиентское приложение

### 3.1 Runtime-конфигурация и enrollment

Статус 2027-01-01: добавлены runtime config store, экран ввода URL/org/двух
SPKI pins и invite-регистрация в Android UI; сервер принимает
`AUTH_ADDITIONAL_ORIGINS` и отдаёт `/.well-known/assetlinks.json` по
`ANDROID_ASSETLINKS_SHA256`. Android Key Attestation подключён: Android-клиент
создаёт свежий Keystore-ключ с attestation challenge, сервер проверяет chain
до pinned Google roots, package/signing certificate, challenge и revocation.

Нужно добавить экран/поток «Подключиться к организации»:

- ввод/сканирование QR: server URL, org display name, invite token,
  TLS pin(s), maybe org id;
- проверка HTTPS, формата URL, сертификата/pin;
- сохранение профиля в encrypted storage (SQLCipher/KeyStore);
- выбор активного профиля;
- смена/удаление профиля с предупреждением о локальных данных;
- после enrollment — WebAuthn registration/login и new-device approval.

Нельзя делать `AUTH_BASE_URL` и TLS pins compile-time единственными: это
делает невозможным self-hosted.

### 3.2 Per-org identity

- `AUTH_RP_ID` = домен организации (например `messenger.example.org`).
- Passkey привязан к домену; смена домена ломает passkeys.
- Android Digital Asset Links:
  `https://<org-domain>/.well-known/assetlinks.json`, package
  `com.tessera.app`, SHA-256 подписи APK.
- Android native origin:
  `android:apk-key-hash:<base64url(SHA-256 signing cert)>`; сервер должен
  принимать его наряду с HTTPS origin. Текущий сервер принимает один
  `expectedOrigin` — это нужно исправить.
- Нужны стабильные домены и план миграции/ротации.

### 3.3 TLS pinning

- Pin(s) нельзя жёстко прописать под всех заказчиков.
- При enrollment клиент получает 2 SPKI pins (current + backup) или
  подтверждает сертификат customer CA.
- Нужна процедура ротации и fail-closed поведение.
- Альтернатива для enterprise: системный trust store + customer CA; pin
  опционален/политика организации. Решение должно быть явным.

### 3.4 Push и уведомления

- Один универсальный APK имеет один FCM project id в `google-services`
  конфигурации; динамически сменить FCM project нельзя.
- Варианты:
  - vendor FCM project: центральная зависимость/секрет вендора, конфликтует с
    полностью автономным on-prem;
  - per-customer build с их Firebase config: белые сборки/сложность поддержки;
  - без FCM: WebSocket/foreground/UnifiedPush, с ограничениями Android;
  - enterprise MDM/push gateway.
- Для internal dogfood допустим вариант без FCM или с явно выбранным
  per-org подходом; для production нужен отдельный дизайн.
- iOS APNs недоступен без Apple Developer Program; iOS без push не является
  полноценным продуктом.

### 3.5 Обновления приложения

- Android: vendor-signed release APK; customer MDM/private store; встроенная
  проверка подписи/версии; никаких центральных Play-зависимостей.
- iOS: без Apple account обновления невозможны; возможен только отдельный
  путь через Apple-аккаунт заказчика/вендора.
- Нельзя встраивать в APK долгоживущие signing/секреты.

## 4. Серверное окружение

### 4.1 Минимальный single-node pilot

Deployment-файлы: [deploy/onprem/README.md](../deploy/onprem/README.md).
Проверено на WSL2 Ubuntu/Docker: PostgreSQL 18, auth, relay, Caddy с
internal CA, admin bootstrap/login/invite, invite API, backup/restore и
restart persistence. Live two-server federation с TLS проверена в отдельном
lab на self-signed CA ([deploy/federation-lab](../deploy/federation-lab/README.md));
публичный customer DNS/ACME ещё не проверен.

Рекомендуемый первый профиль:

- Linux VM/сервер заказчика (Ubuntu LTS);
- Docker Compose:
  - reverse proxy (Caddy/Traefik) с TLS;
  - auth;
  - relay;
  - push (optional);
  - PostgreSQL accounts;
  - PostgreSQL relay (отдельный instance/кластер, backup off);
- локальный KMS/HSM либо customer KMS;
- systemd/healthchecks/backup scripts;
- admin CLI/bootstrap;
- offline install bundle (для air-gapped — отдельно).

Позже — Kubernetes/HELM для HA, если заказчику это нужно. Не делать HA
обязательным для pilot-версии, но описать upgrade/rollback.

### 4.2 Локальный KMS/secrets

Текущий код требует AWS KMS/Secrets Manager. Для on-prem нужно:

- интерфейс `KeyService` уже есть; добавлен `LocalKmsKeyService` (field
  encryption/HMAC/ES256 JWT, unit tests) + загрузчик файлов master/private;
  новый `onprem-auth-main` использует его и invite-only. Старый `auth-main`
  всё ещё AWS-режим; Android runtime enrollment, admin UI, federation
  discovery, signed address resolve, remote prekey lookup, device-facing
  federation API и server-to-server envelope delivery подключены; Android
  ChatTransport remote text/receipt path и remote-contact storage/UI
  подключены, remote attachments поддержаны, remote receive/receipts и
  safety-number проверены two-transport тестом; Android Key Attestation
  подключён; live two-server TLS lab и key rotation/block проверены;
- мастер-ключ: HSM/PKCS#11/TPM или файл с restrictive ACL + systemd
  credentials для pilot; production — HSM/customer KMS;
- field encryption/HMAC/ES256 signing ключи per-org;
- backup/restore мастера ключей; потеря = потеря данных;
- ротация и аудит;
- секреты: Docker secrets/systemd, не в env/логах;
- запретить дефолтные/тестовые ключи в production.

### 4.3 Администрирование

Статус: web admin UI на `/admin` (password + TOTP, Argon2id, session cookie +
CSRF, bootstrap через `pnpm admin:create`, lockout recovery через
`pnpm admin:reset`). Есть dashboard, invites, users/devices, federation
discovery/allowlist/re-discovery/fingerprints/block, system/health/version,
accounts backup download/restore, self-service password change и audit.
Signing-key rotation выполняется host CLI `onprem:rotate-signing` с restart;
полная ротация master/field/HMAC ключа с re-encryption данных пока не
автоматизирована.

Нужны новые возможности:

- bootstrap первого администратора (one-time token при установке);
- приглашения пользователей; отключить открытую регистрацию для on-prem;
- управление пользователями/устройствами, revoke, audit;
- backup/restore и проверка восстановления;
- обновление серверных компонентов и миграции;
- health/readiness, support bundle без plaintext;
- политики retention/TTL и подтверждение отсутствия relay backup.

### 4.4 Reverse proxy и домен

- TLS: Let's Encrypt (нужен публичный DNS) или сертификат заказчика;
- HSTS, security headers;
- `/internal/*` только private network/mTLS;
- WebSocket upgrade;
- `/.well-known/assetlinks.json`;
- `/.well-known/jwks.json`;
- support/legal страницы могут быть на вендорском сайте, но privacy/contact
  для организации — на её домене.

## 5. Безопасность и trust model

Self-hosted меняет trust boundary:

- организация контролирует сервер; вендор не имеет доступа к данным по
  умолчанию;
- E2EE защищает content от сервера, но сервер организации видит metadata
  (IP, время, размер, routing/device IDs);
- администратор организации может быть привилегированным insiders-риском;
- нет глобального trust anchor/CT/KMS вендора;
- нужно явно определить: кто владеет ключами, кто может обновлять сервер,
  кто имеет доступ к backup, как происходит incident response;
- Play Integrity/App Attest нельзя считать доступными; Android Key Attestation
  и enrollment/invite становятся частью anti-abuse (Key Attestation реализован,
  real-device проверка ещё нужна);
- per-org TLS pin/CA policy и update signing — критичны;
- AGPL/libsignal: распространение серверного/клиентского ПО заказчикам —
  юридический вопрос (DEV-009), не технический.

## 6. Что замораживаем

- глобальный GCP staging и глобальные Terraform GCP-модули (если не нужны для
  вендорского CI/сайта);
- глобальные аккаунты/relay в одном облаке;
- обязательные Twilio/Play Integrity/App Attest/APNs для сервера;
- iOS TestFlight как условие ближайшего pilot (без Apple account он
  недоступен);
- единый фиксированный `AUTH_BASE_URL` в APK.

## 7. Решения 2027-01-01 и оставшиеся вопросы

Решено:

1. **Cross-org** — да, федерация обязательна; pilot — allowlist.
2. **APK** — один универсальный APK с runtime onboarding.
3. **Deployment** — single-node Docker Compose на pilot; Kubernetes/HA позже.
   Air-gapped несовместим с cross-org.
4. **Домен/TLS** — домен и TLS заказчика; вендорский `tesseramsg.com` не
   является сервером переписки.
5. **iOS** — не поставляется; Apple-аккаунтов у вендора/заказчиков нет.
6. **Push** — на pilot без FCM/APNs; доставка WebSocket/pull, только активное
   приложение.
7. **SMS** — на pilot без SMS; invite-only.
8. **KMS** — локальный master-key file на pilot; HSM/customer KMS до
   production.
9. **Admin UI** — обязателен уже к pilot.

Технические решения для baseline зафиксированы:

10. **Federation** — allowlist-only; signed HTTP + TLS + per-server key;
    open federation позже.
11. **User addressing** — `localpart@domain`, admin-assigned, lowercase ASCII.
12. **Admin UI** — server-rendered minimal web UI на сервере организации.
13. **Federation metadata** — allowlist/keys пока домен разрешён; envelopes
    только TTL ≤ 7 дней; логи 7 дней; постоянного архива нет.

Остаётся только:

14. **Лицензирование** — AGPL-совместимая поставка или коммерческая лицензия
    libsignal; нужен юрист до внешнего pilot.
15. **Пилотные организации** — нужны 2+ реальных домена/сервера для проверки
    федерации.

## 8. Рекомендуемый первый профиль

Для ближайшего Android-only internal dogfood:

- single-node Docker Compose на Linux VM заказчика;
- один origin `https://messenger.<customer-domain>`;
- reverse proxy + auth + relay + PostgreSQL accounts/relay;
- local KMS с customer-provided master key (pilot), HSM — до beta;
- invite-only onboarding, без SMS и без FCM на первом этапе;
- Android APK vendor-signed, direct/MDM; iOS не поставляем;
- per-org TLS pin/CA из enrollment;
- **cross-org federation allowlist** между пилотными организациями (см.
  [federation-architecture.md](federation-architecture.md)), без open federation;
- **web admin UI** + CLI one-time bootstrap;
- backup только accounts DB; relay без backup;
- Android Key Attestation + passkey native origin/assetlinks;
- сервер имеет публичный HTTPS endpoint для федерации.

Это минимальный реалистичный путь. Он не делает продукт production-ready, но
позволяет начать реальный on-prem pilot.

## 9. Остающиеся шаги

1. Проверить customer Linux host/public DNS/ACME (локальный WSL2 Docker stand и
   live two-server federation lab уже проверены).
2. Android Key Attestation на физическом устройстве и ротация pinned Google
   roots/revocation.
3. Полная master/field/HMAC rotation с re-encryption или переход на HSM;
   signing-key rotation уже есть через host CLI.
4. Android signed APK/MDM/Play/TestFlight внешние доступы; iOS distribution.
5. Crypto/pentest review, privacy/legal/AGPL sign-off, load/DR/beta operations.
6. Собрать single-node pilot и проверить на тестовых организациях.
