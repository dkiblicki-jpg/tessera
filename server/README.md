# Backend: relay + auth + push core (pre-production)

Пакет содержит три сервиса с раздельными зонами ответственности:

- **Relay** — opaque envelopes, TTL ≤ 7 суток, DPoP-bound access tokens,
  generic wake, internal drain. Без sender, без backup.
- **Auth** — регистрация по SMS, passkey/WebAuthn, TOTP, recovery-хеши,
  первое устройство, вход с passkey+TOTP, pending-устройство, refresh
  rotation, step-up, подтверждение/отзыв устройств, logout, удаление аккаунта,
  шифрованные push-токены.
- **Push** — внутренний wake по routing id, расшифровка push-токена и
  generic-сигнал через FCM/APNs. Контент/отправитель/push-токен не логируются.

Это всё ещё **не полный production backend**: edge WAF не развёрнут (IaC-модуль есть),
Play Integrity/App Attest E2E/credentials, mobile prekey rotation/replenishment E2E,
OTel/SLO и реальной проверки FCM/APNs. Отсутствующее не заменено mock-сервисами. Полный статус —
корневой [README](../README.md).

## Что реализовано

### Relay (`src/main.ts`)

- `POST /v1/relay/envelopes` — opaque ciphertext, TTL 60..604800 секунд,
  idempotency по `id`, лимит 1 MiB, DPoP-bound access token.
- `GET /v1/relay/envelopes` — pull только для routing id из токена.
- `POST /v1/relay/envelopes/{id}/ack` — удаление без sender/истории.
- `offline_envelopes`: CHECK на TTL ≤ 7 суток и размер; нет sender/account FK.
- Sweeper и generic wake publisher.
- DPoP proof с `ath`, `htm`, `htu`, `iat`, `jti`, replay cache.
- Structured logs без URL/body/query/envelope id; security headers.

### Auth (`src/auth-main.ts`)

- `POST /v1/registration/sms/start` / `sms/verify` — SMS-подтверждение номера,
  HMAC-хранилище OTP, 5 попыток, TTL и rate limit. Провайдер — Twilio; секрет
  в AWS Secrets Manager, не в env/репозитории.
- Passkey: registration options/complete, discoverable login, verification
  через `@simplewebauthn/server`, UV required, challenge TTL/one-time,
  sign-count update.
- TOTP: клиентский 160-bit secret, KMS-envelope encryption, RFC 6238 ±1 окно,
  монотонный `last_used_step` (условный UPDATE защищает от replay, включая
  конкурентные запросы).
- 10 одноразовых recovery-кодов: при enrollment сервер получает только
  Argon2id-хеши; при recovery один или два plaintext-кода проверяются по TLS
  против хешей и не сохраняются/не логируются.
- Prekeys: `POST /v1/devices/{id}/keys` принимает signed/Kyber/one-time public
  prekeys только от владельца устройства; `GET /v1/devices/{id}/bundle`
  возвращает identity/signed/Kyber и атомарно расходует один one-time prekey.
  При исчерпании OTK возвращается null (libsignal допускает bundle без OTK).
  `GET /v1/devices/resolve?routing_id=...` — manual pairing: возвращает
  account/device ids + bundle по opaque routing id, без phone/name/contacts.
  `GET /v1/devices/{id}/identity` — account/device/identity card без prekeys и
  без расходования OTK; используется клиентом для аутентификации sender header
  входящего opaque envelope.
- Первое устройство становится trusted только после SMS+passkey+TOTP+recovery.
- Логин: passkey + TOTP → новое устройство `pending` → access token со scope
  `device:pending` (relay его не принимает). После passkey сервер возвращает
  `suggested_signal_device_id` (свободный 1..127), чтобы новый device не
  столкнулся с существующим signal id.
- Step-up: passkey UV + TOTP → одноразовый action-bound JWT (5 минут) +
  grant в БД.
- Подтверждение нового устройства с trusted-устройства; после approve
  refresh даёт scope `session`.
- Logout, отзыв одного устройства, revoke-all с `keep_current`, удаление
  аккаунта; все чувствительные операции — через step-up. Account deletion
  удаляет auth/device/key metadata, SMS-challenges и оставляет только
  pseudonymous audit event. Отзыв/удаление ставит `relay_drains` в
  transactional outbox; auth пытается выполнить drain сразу и повторяет его
  background worker'ом. При недоступности relay envelope остаётся до TTL ≤7
  суток как fallback. Auth проверяет `isDeviceUsable` (pending допустим до
  approval) на каждом своём запросе; relay вызывает
  `/internal/auth/device-status` (только active) с 5-секундным
  cache. При недоступности auth relay fail-closed; остаточное окно ≤5с,
  access TTL 2 минуты (DEV-015).
- Refresh token: 256-bit opaque, в БД только SHA-256; rotation, reuse detection
  с отзывом family. DPoP proof на refresh без `ath` (RFC 9449 token endpoint
  profile).
- JWKS: `/.well-known/jwks.json`; подпись JWT и шифрование полей — AWS KMS
  (`AwsKmsKeyService`), private key в процесс не попадает. DPoP signing key —
  P-256, на устройстве; сервер получает только публичный JWK.
- Аккаунт-БД: users, devices, public prekeys, WebAuthn, TOTP, recovery hashes,
  refresh sessions, step-up grants, audit, HMAC-keyed rate-limit windows.
  **Нет** сообщений, чатов, контактов, вложений, поиска, envelopes.
- Auth rate limiting: SMS start/verify, passkey login, TOTP, step-up, refresh,
  prekey bundle/upload — fixed-window в БД, ключи — HMAC(identifier), без PII
  в plaintext. Relay имеет per-device fixed-window limits на upload/pull/ack;
  edge-waf Terraform-модуль добавлен, но не развёрнут; per-routing storage quotas реализованы.
- Миграции разделены: `migrations/relay` и `migrations/accounts`. Account DB
  не получает `offline_envelopes`; relay DB не получает accounts.
- Production main требует KMS, Secrets Manager, Twilio secret, RP/origin/
  issuer/audience; без них не стартует. Dev-ключей в production-пути нет.

### Account recovery (`src/identity/service.ts`)

- `POST /v1/auth/recovery/start` — phone + два разных неиспользованных
  recovery-кода; коды проверяются через Argon2id hashes, сразу помечаются
  использованными, создаётся запрос с 72-часовым `not_before` и SMS-предупреждением.
- `POST /v1/auth/recovery/claim` — только после 72 часов и с одноразовым
  `claim_secret`; отзывает все устройства/refresh-сессии, удаляет passkey/TOTP/
  recovery-коды/prekeys/push-токены, сбрасывает account в `pending`, ставит
  relay-drain для старых routing id и выдаёт registration ticket.
- `GET /v1/auth/recovery/requests` — активное trusted-устройство видит pending
  запросы без claim secret; `POST /v1/auth/recovery/cancel` отменяет до claim.
- До claim факторы и устройства не меняются. 72-часовое окно ограничивает
  немедленный захват украденными кодами; SMS/trusted device — канал отмены.
- После claim старые identity keys безвозвратно потеряны; пользователь заново
  enroll'ит passkey/TOTP/recovery codes и новое устройство.
- Потерян только passkey: `POST /v1/auth/recovery/passkey` (phone + TOTP code +
  один recovery code) выдаёт короткоживущий recovery ticket; через обычные
  `/v1/auth/webauthn/register/{begin,complete}` enroll'ится новая passkey, старые
  passkeys удаляются при успешном complete.
- Потерян только TOTP: passkey-login ticket + один recovery code через
  `POST /v1/auth/recovery/totp` выдаёт recovery ticket; обычные
  `/v1/auth/totp/{enroll,confirm}` заменяют TOTP, ticket consume'ится только
  после подтверждения.
- SMS fallback потерянного TOTP: passkey-login ticket + зарегистрированный
  phone через `POST /v1/auth/recovery/sms/{start,verify}`; SMS-код даёт только
  recovery ticket для TOTP-замены, не логин. Phone сверяется с account
  phone_hmac, login ticket и SMS challenge consume'ятся вместе; SIM-swap
  предупреждение в app, residual в `DEV-019`/C-06.
- SMS fallback потерянного passkey: `POST /v1/auth/recovery/passkey/sms/start`
  сначала проверяет текущий TOTP, затем отправляет SMS;
  `/verify` выдаёт recovery ticket для enrollment replacement passkey. Без TOTP
  SMS не отправляется; SMS не является login.
- Recovery ticket одноразовый, 5 мин; recovery code consume'ится в той же
  транзакции. TOTP helper обновляет `last_used_step`. SMS-предупреждение —
  best-effort (`DEV-019`).

### WebSocket (`GET /v1/relay/ws`)

- Тот же DPoP-bound access token, что и для HTTP; handshake аутентифицируется
  через `Authorization: DPoP` + `DPoP` proof (`htu` = путь WS).
- Сервер отправляет только `{"type":"connected"}` и `{"type":"wake"}`;
  ciphertext/отправитель/размер сообщения в WS не передаются, клиент делает
  authenticated pull.
- `RelayHub` — in-process fan-out по routing id; его наполняет `PostgresWakeBus`
  через PostgreSQL LISTEN/NOTIFY (payload = только base64url routing id, без
  content/sender/message id). Это работает между инстансами без Redis.
- Соединение живёт ≤2 минут (access token 2 минуты), ping каждые 30 секунд,
  затем требуется reconnect. Уведомления bus не являются durable queue.
- Push и периодический pull остаются гарантией доставки; пропущенный wake не
  теряет сообщение.
- Endpoint не логирует URL/query/envelope id; access token не пишется в логи.

### Relay rate limits

- DB-backed fixed windows: upload 60/мин, pull 120/мин, ack 120/мин на
  устройство; при превышении — `429` + `Retry-After`.
- Bucket = SHA-256(scope + device id), TTL окна; в таблице нет content/phone/
  contact/account. Строки удаляются sweeper-ом.
- Это safety valve внутри relay (rate limits и per-routing storage quotas); edge WAF deployment/DDoS-защита
  остаются обязательными.

### Push (`src/push/main.ts`)

- `POST /v1/push-tokens` в auth: принимает FCM/APNs token только от active
  устройства с совпадающей платформой; хранит AES-GCM ciphertext,
  обёрнутый account KMS key. `DELETE /v1/push-tokens` удаляет токен текущего
  устройства; logout/revoke делают то же.
- `POST /internal/push/wake` в push: принимает opaque routing id, находит
  active device + encrypted token, расшифровывает, отправляет generic wake.
  Endpoint внутренний, mTLS/service mesh; edge не публикует `/internal/*`.
- FCM: HTTP v1, data-only `{t:"wake"}`, OAuth2 service account из Secrets
  Manager; 404/410 → токен удаляется.
- APNs: HTTP/2, token JWT ES256, generic `loc-key` alert, без sender/текста;
  404/410 → токен удаляется.
- Coalescing wake ≤1/5 секунд на устройство; push является best-effort.
- Push Service использует только KMS field-decryptor (без signing/HMAC прав)
  и account DB read; он не имеет доступа к relay envelopes/контенту.

### Тесты

- Relay: 12 API-тестов + 5 store/schema-тестов; TTL, ack, cross-device,
  idempotency, DPoP replay, authenticated WebSocket wake, internal drain,
  per-device fixed-window rate limits, отсутствие sender/message-таблиц.
- E2EE: реальный libsignal 0.110.0 PQXDH/prekey bundle/Double Ratchet.
- Auth: 14 сервисных тестов и 1 HTTP e2e: SMS→passkey→TOTP→recovery→device,
  login на pending-устройстве, step-up, approve, refresh, reuse detection,
  rate limiting, logout, device revoke/revoke-all, account deletion, encrypted
  push token registration/deletion, prekey bundle/OTK consumption/replenishment,
  two-code/72h recovery with cancel and factor reset, lost-passkey recovery
  (TOTP+code) and lost-TOTP recovery (passkey+code).
- Push: 4 теста: decrypt routing target, generic wake, FCM data-only payload,
  invalid-token cleanup, APNs token validation.
- KMS adapter: fake KMS с реальной локальной криптографией; DER→JWS
  конвертация; проверка JWT по JWKS.
- Twilio adapter: форма/авторизация; токен не логируется.
- Software WebAuthn authenticator: реальные P-256 keys, реальный CBOR
  attestation и DER-подписи (не mock verification).
- Итого: **59 тестов**; дополнительно 2 live PostgreSQL теста (wake bus и two-instance relay) при `TEST_DATABASE_URL`.

## Что НЕ реализовано

- Реальная проверка FCM/APNs с production credentials (unit-тесты используют
  fake transport/credentials).
- Edge WAF deployment и Play Integrity/App Attest E2E/credentials. Relay и Auth имеют DB
  rate limiting, но этого недостаточно без edge-защиты.
- Плановая (не recovery) смена TOTP/passkey.
- Contact discovery, группы/MLS.
- OpenTelemetry exporter, SLO-дашборды, алерты.
- Production deployment/IaC для auth (relay DB Terraform-модуль есть).
- Mobile UI/интеграция и iOS.

## Запуск и тесты

```powershell
cd server
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
```

Тесты используют PGlite и эфемерные ключи, создаваемые в процессе. В
репозитории нет production-секретов. Тест libsignal создаёт эфемерные
identity/prekeys/prekey-bundle.

## Миграции

```powershell
$env:DATABASE_URL = 'postgres://...'
$env:MIGRATIONS_SET = 'relay'      # или 'accounts'
pnpm migrate
```

`MIGRATIONS_SET` обязателен. Не применяйте `accounts` к relay DB и наоборот.

Relay DB — отдельный кластер с **выключенными** backup, PITR, WAL archiving и
логическими дампами. Account DB — отдельный кластер с backup/PITR для
auth-метаданных. Приложение это не проверяет; проверка — infra/cloud audit.

## Конфигурация relay

| Переменная | Назначение |
|---|---|
| `DATABASE_URL` | Relay DB |
| `AUTH_JWKS_URL` | JWKS auth-сервиса (HTTPS) |
| `AUTH_ISSUER`, `AUTH_AUDIENCE` | Проверка access JWT |
| `AUTH_DEVICE_STATUS_URL` | внутренний HTTPS endpoint auth `/internal/auth/device-status` (mTLS/service mesh) |
| `INTERNAL_SERVICE_TOKEN` | общий высокоэнтропийный Bearer для `/internal/*`; только service mesh |
| `PUBLIC_ORIGIN` | origin для DPoP `htu` |
| `PUSH_WAKE_URL` | внутренний push/signal endpoint (HTTPS/service mesh) |
| `LISTEN_HOST`, `LISTEN_PORT` | приватный listen address |
| `DATABASE_POOL_SIZE` | pool size |
| `RELAY_MAX_ENVELOPES_PER_ROUTING` | максимум pending envelopes на recipient routing (default 10000) |
| `RELAY_MAX_BYTES_PER_ROUTING` | максимум pending bytes на recipient routing (default 64 MiB) |

Per-routing storage quota — safety valve: при превышении upload возвращает
`429 recipient_storage_full`; idempotent повтор того же envelope id разрешён.
Проверка выполняется в транзакции, но не serializable: возможна небольшая
гонка между параллельными upload в один routing; edge WAF deployment/load-тест остаются
обязательными (DEV-014).

Relay DB role должен иметь право `LISTEN/NOTIFY`; `PostgresWakeBus` открывает
отдельное соединение для LISTEN. Payload — только routing id; канал не является
durable queue. При недоступности LISTEN/NOTIFY relay стартует local-only
(WS-wake между инстансами деградирует), push/pull продолжают работать;
`wake_bus_unavailable` пишется в stderr.

## Конфигурация auth

| Переменная | Назначение |
|---|---|
| `DATABASE_URL` | Account DB |
| `AWS_REGION` | KMS/Secrets Manager region |
| `KMS_ACCOUNT_ENCRYPTION_KEY_ID` | KMS key для phone/TOTP/device name |
| `KMS_HMAC_KEY_ID` | KMS HMAC key для phone index/OTP |
| `KMS_SIGNING_KEY_ID` | KMS P-256 key для access/step-up JWT |
| `TWILIO_SECRET_ARN` | Secrets Manager secret `{accountSid,authToken,from}` |
| `PLAY_INTEGRITY_SECRET_ARN` | Secrets Manager service-account JSON `{client_email,private_key}` for Play Integrity |
| `PLAY_INTEGRITY_PACKAGE_NAME` | Android package name (`com.tessera.app`) checked in Play Integrity payload |
| `APP_ATTEST_BUNDLE_ID` | iOS bundle identifier checked in App Attest |
| `APP_ATTEST_TEAM_ID` | Apple Developer Team ID checked in App Attest |
| `APP_ATTEST_ALLOW_DEVELOPMENT` | `true` only for Apple development-environment attestations; default false |
| `RELAY_INTERNAL_DRAIN_URL` | внутренний HTTPS endpoint relay `/internal/relay/drain` (mTLS/service mesh) |
| `INTERNAL_SERVICE_TOKEN` | Bearer для `/internal/auth/device-status`; общий с relay, только service mesh |
| `AUTH_RP_ID`, `AUTH_RP_NAME` | WebAuthn RP |
| `AUTH_EXPECTED_ORIGIN` | WebAuthn origin |
| `AUTH_PUBLIC_ORIGIN` | DPoP origin |
| `AUTH_ISSUER`, `AUTH_AUDIENCE` | JWT issuer/audience |
| `LISTEN_HOST`, `LISTEN_PORT` | приватный listen address |

`KMS_ACCOUNT_ENCRYPTION_KEY_ID` должен быть symmetric ENCRYPT_DECRYPT CMK,
`KMS_HMAC_KEY_ID` — HMAC CMK, `KMS_SIGNING_KEY_ID` — asymmetric ECC_NIST_P256
SIGN_VERIFY CMK. Ключи разных env не смешиваются.

## Конфигурация push

| Переменная | Назначение |
|---|---|
| `DATABASE_URL` | account DB (read-only рекомендуется) |
| `AWS_REGION` | KMS/Secrets Manager region |
| `KMS_ACCOUNT_ENCRYPTION_KEY_ID` | только Decrypt/GenerateDataKey для push-токенов |
| `FCM_SECRET_ARN` | Secret `{projectId,clientEmail,privateKey}` |
| `APNS_SECRET_ARN` | Secret `{teamId,keyId,privateKey,topic,host?}` |
| `LISTEN_HOST`, `LISTEN_PORT` | приватный listen address |

Push Service не должен иметь прав на signing/HMAC KMS-ключи или relay DB.
`/internal/push/wake` не публикуется edge; доступ только через mTLS/service mesh.

## Модель угроз для кода

- Access JWT и DPoP proof проверяются на каждом защищённом запросе. DPoP proof
  содержит `ath` (hash access token), `htm`, `htu`, `iat`, `jti`; refresh
  proof содержит `htu/htm/iat/jti` без `ath`. Replay защищён таблицей.
- DPoP nonce не используется в v1.0; это ограничение профиля RFC 9449.
- Relay не хранит sender; видит routing id получателя и транзитно IP.
- Envelope id не логируется. Ciphertext-ответы `no-store`.
- TOTP replay защищён монотонным шагом и условным UPDATE.
- New-device approval требует trusted-устройство и step-up.
- `offline_envelopes` не backup-ится; потеря при аварии — by design.
- Auth DB не содержит envelopes/messages.
- После регистрации TOTP enrollment НЕ считается завершённым, пока код не
  подтверждён; recovery-коды генерируются клиентом; сервер хранит hashes, а в
  recovery сверяет plaintext-код(ы) без логирования/сохранения.
- Account/device deletion удаляет auth/device/key metadata и ставит
  relay-drain в outbox; drain повторяется до успеха, TTL ≤7 суток остаётся
  fallback.
- Access token после device revoke/account delete: auth проверяет статус на
  каждом запросе, relay — через device-status introspection с 5-секундным
  cache; refresh отзывается сразу. Residual ≤5с — `DEV-015`.

## Что проверить перед production

1. Проверить FCM/APNs с production credentials, payload capture и provider
   outage/rate-limit сценарии; настроить ротацию секретов.
2. Проверить load/failover multi-instance relay (live two-instance wake уже проверен),
   reconnect/backpressure, WS load/soak и отсутствие persistence.
3. Развернуть edge WAF, проверить Play Integrity/App Attest E2E/credentials; провести load-тест
   relay rate limits и проверить 429/retry behavior на edge.
4. Реализовать плановую смену TOTP/passkey; device-status introspection уже
   закрывает access JWT revocation, но WebSocket connections нужно
   пересматривать при revoke.
5. Реализовать multi-device key delivery в мобильных клиентах и полный
   prekey rotation/replenishment E2E.
6. Провести независимый security review/пентест Auth/Relay/DPoP/TOTP/WebAuthn.
7. Настроить OTel/metrics/алерты по SLO.
8. Убедиться, что relay backups/PITR выключены, account backup/PITR включены;
   это должно проверяться автоматически.
9. Добавить load/soak/chaos/DR-тесты и app-store readiness.
