# Переход на self-hosted per-organization

Статус: **проектное изменение, 2027-01-01**. Прежняя модель «один глобальный
сервис в облаке» заменяется на **отдельное серверное окружение у каждой
организации**. Клиенты подключаются к серверу своей организации; глобального
сервера / глобального relay / глобального accounts-сервиса нет.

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
| Push | общий FCM/APNs | per-org optional; FCM per-app project; iOS APNs требует Apple account |
| Attestation | Play Integrity/App Attest | Android Key Attestation + enrollment policy; App Attest только если есть Apple |
| App config | BuildConfig, один сервер | runtime onboarding: server URL + invite + org + TLS pin |
| Distribution | Play/TestFlight | Android: signed APK/MDM/private store; iOS: blocked без Apple account |
| Admin | нет | bootstrap первого администратора, приглашения, пользователи, backup/restore, updates |
| Federation | не было | по умолчанию нет; cross-org messaging требует отдельного проекта |
| Support | центральный | per-org support bundle/diagnostics без центрального доступа к данным |

## 3. Клиентское приложение

### 3.1 Runtime-конфигурация и enrollment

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

- интерфейс `KeyService` уже есть; добавить local/customer-KMS adapter;
- мастер-ключ: HSM/PKCS#11/TPM или файл с restrictive ACL + systemd
  credentials для pilot; production — HSM/customer KMS;
- field encryption/HMAC/ES256 signing ключи per-org;
- backup/restore мастера ключей; потеря = потеря данных;
- ротация и аудит;
- секреты: Docker secrets/systemd, не в env/логах;
- запретить дефолтные/тестовые ключи в production.

### 4.3 Администрирование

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
  и enrollment/invite становятся частью anti-abuse;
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

## 7. Что нужно решить до кода

1. **Cross-org messaging**: нужны ли пользователям разных организаций
   переписка/федерация? Если да — это отдельный протокол/проект; по умолчанию
   нет.
2. **Один APK или white-label**: один универсальный APK с onboarding или
   отдельные сборки под заказчика?
3. **Deployment target**: single-node Docker Compose или Kubernetes/HA?
   Есть ли air-gapped требования?
4. **TLS/домен**: домен заказчика + его сертификат/Let's Encrypt, или
   vendor-managed поддомены `*.tesseramsg.com`?
5. **Distribution/iOS**: готовы ли заказчики предоставлять Apple Developer
   аккаунт/подпись? Если нет — iOS остаётся непоставляемым.
6. **Push**: FCM vendor project, per-customer Firebase, или без push?
7. **SMS**: локальный провайдер заказчика или invite-only?
8. **KMS/HSM**: HSM/Vault/cloud KMS заказчика или локальный master-key file
   для pilot?
9. **Admin UI**: нужен ли уже к pilot или достаточно CLI/bootstrap?
10. **Лицензирование**: AGPL-совместимая поставка или коммерческая лицензия
    libsignal (юрист).

## 8. Рекомендуемый первый профиль

Для ближайшего Android-only internal dogfood:

- single-node Docker Compose на Linux VM заказчика;
- один origin `https://messenger.<customer-domain>`;
- reverse proxy + auth + relay + PostgreSQL accounts/relay;
- local KMS с customer-provided master key (pilot), HSM — до beta;
- invite-only onboarding, без SMS и без FCM на первом этапе;
- Android APK vendor-signed, direct/MDM; iOS не поставляем;
- per-org TLS pin/CA из enrollment;
- без cross-org federation;
- администратор через CLI + one-time bootstrap;
- backup только accounts DB; relay без backup;
- Android Key Attestation + passkey native origin/assetlinks.

Это минимальный реалистичный путь. Он не делает продукт production-ready, но
позволяет начать реальный on-prem pilot.

## 9. Следующие шаги

1. Ответить на вопросы раздела 7.
2. Заморозить глобальный GCP-план и обновить `architecture.md`/`threat-model.md`
   под per-org trust boundary.
3. Спроектировать on-prem install/upgrade/backup и admin bootstrap.
4. Убрать AWS/Twilio/Play/App Attest из обязательного runtime; добавить
   local KMS, generic SMS/invite, optional push.
5. Переделать Android config на runtime enrollment + per-org pins.
6. Собрать single-node pilot и проверить на тестовой организации.
