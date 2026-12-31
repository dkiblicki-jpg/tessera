# 5. API и модель данных сервера

API versioning: `/v1`. Transport: HTTPS only (TLS 1.3) + WSS. Content type:
`application/json` для метаданных, `application/octet-stream` для запросов
envelope (ciphertext не оборачивается в base64 на горячем пути). OpenAPI
контракт — [openapi.yaml](../openapi.yaml). Ошибки — RFC 7807 problem+json без
внутренних деталей.

**Статус реализации:** relay API и auth-core (SMS-регистрация, passkey+TOTP,
recovery-хеши, login pending-устройства, refresh rotation, step-up, device
approval, список устройств, logout, отзыв устройств, account deletion)
реализованы. SMS fallback остаётся контрактным/нереализованным. Delayed
recovery (2 кода + 72h + claim reset), push token registration, FCM/APNs wake,
prekey bundle/upload и authenticated WebSocket реализованы. Отзыв/удаление аккаунта
ставит relay-drain в transactional outbox; auth worker повторяет его до успеха.
Access JWT отозванного устройства отклоняется auth (проверка статуса в БД на
каждом запросе) и relay (device-status introspection, cache 5с); остаточное
окно ≤5с (DEV-015).

## 5.1 Аутентификация и заголовки

- `Authorization: DPoP <access-token>` (JWT ES256, 2 минуты).
- `DPoP: <proof>` на каждом запросе и на `/token/refresh`; proof подписан
  P-256 device key, `htm/htu/iat/jti/nonce`; сервер выдаёт DPoP nonce.
- `Idempotency-Key`: UUIDv4 на создание envelope, refresh, step-up.
- `X-Request-Id`: генерируется клиентом/edge; не содержит PII.
- Attestation передаётся как `device.attestationToken` в
  `/v1/registration/complete` и `/v1/auth/totp/verify`; он не логируется.
  X-Attestation не используется. Android: Play Integrity token. iOS: App Attest
  JSON `{keyId, attestation}`; challenge = одноразовый registration/login
  ticket, `clientDataHash = SHA-256(ticket)`. Android Play Integrity nonce =
  `base64url(SHA-256(ticket))`; сервер проверяет `requestDetails.nonce`/
  `requestHash`. Сервер хранит только SHA-256 token в `attestation_replays`
  с TTL 10 минут и отклоняет повторное использование attestation token.
- Никаких `X-User-Id`/`X-Device-Id`, которым можно доверять.
- Content-Security-Policy не применима к API; HSTS обязателен.

### Auth scopes

| Scope | Значение |
|---|---|
| `device:pending` | только загрузка публичных ключей, статус approval, logout |
| `session` | обычные операции: envelope, pull, ack, настройки |
| `device:manage` | отзыв устройств; требуется step-up для revoke-all |
| `account:delete` | только с step-up; короткий TTL |
| `step_up` | одноразовый action-bound JWT, ≤5 мин |

## 5.2 Endpoints (сводка)

Полный контракт — в `openapi.yaml`. Ниже назначение и инварианты.

### Аутентификация/регистрация

| Метод | Путь | Назначение | Примечания |
|---|---|---|---|
| POST | `/v1/registration/sms/start` | отправка OTP на E.164 | uniform response; rate limit; no enumeration |
| POST | `/v1/registration/sms/verify` | проверка OTP, registration ticket | OTP <5 мин, attempts ≤5 |
| POST | `/v1/auth/webauthn/register/begin` | WebAuthn registration options | after SMS verify; challenge one-time |
| POST | `/v1/auth/webauthn/register/complete` | сохранить credential | verify attestation; UV required |
| POST | `/v1/auth/totp/enroll` | принять TOTP secret (client-generated) | TLS only; KMS encrypt |
| POST | `/v1/auth/totp/confirm` | подтвердить код | single-use; replay check |
| POST | `/v1/auth/recovery-codes` | принять Argon2id hashes | при enrollment plaintext не отправляется; recovery шлёт 1–2 кода по TLS |
| POST | `/v1/auth/recovery/start` | начать recovery двумя кодами | 72h `not_before`; SMS warning; codes consumed |
| POST | `/v1/auth/recovery/passkey` | потерян passkey | phone + TOTP + recovery code → recovery ticket |
| POST | `/v1/auth/recovery/totp` | потерян TOTP | passkey login ticket + recovery code → recovery ticket |
| POST | `/v1/auth/recovery/sms/start` | lost-TOTP SMS fallback | passkey login ticket + registered phone → SMS challenge; не login |
| POST | `/v1/auth/recovery/sms/verify` | код из SMS | consumes login ticket + challenge; recovery ticket для TOTP replacement; phone matched по account HMAC |
| POST | `/v1/auth/recovery/passkey/sms/start` | lost-passkey SMS fallback | TOTP verified first, затем SMS на registered phone; не login |
| POST | `/v1/auth/recovery/passkey/sms/verify` | код из SMS | recovery ticket только для replacement passkey enrollment |
| POST | `/v1/auth/recovery/claim` | сброс факторов после 72h | revoke devices/sessions; drain; registration ticket |
| GET | `/v1/auth/recovery/requests` | pending recovery запросы | trusted active device; no claim secret |
| POST | `/v1/auth/recovery/cancel` | отменить recovery до claim | trusted active device |
| POST | `/v1/registration/complete` | первое устройство | SMS+passkey+TOTP+recovery; device public keys |
| POST | `/v1/auth/webauthn/login/options` | discoverable login options | без username; challenge |
| POST | `/v1/auth/webauthn/login/verify` | assertion | identify user; pending auth; returns `suggested_signal_device_id` (1..127, free) |
| POST | `/v1/auth/totp/verify` | второй фактор | обязателен; pending session |
| POST | `/v1/auth/token/refresh` | rotate refresh | DPoP; reuse detection |
| POST | `/v1/auth/logout` | logout device | revoke refresh |
| POST | `/v1/auth/step-up/options` | WebAuthn UV challenge | sensitive action |
| POST | `/v1/auth/step-up/verify` | passkey + TOTP → step_up JWT | action-bound; one-time |
| POST | `/v1/auth/sms/fallback` | fallback OTP | warnings; never bypass passkey |

### Устройства и ключи

| Метод | Путь | Назначение | Примечания |
|---|---|---|---|
| POST | `/v1/devices/register` | регистрация pending device | DPoP pub, identity pub, prekeys; status pending |
| GET | `/v1/devices` | список устройств | без IP; last seen coarse; `signal_device_id` для self-device sync |
| PATCH | `/v1/devices/{id}` | переименовать устройство | name 1..64; KMS-encrypted at rest; ownership check; no step-up |
| POST | `/v1/devices/{id}/approve` | подтверждение с доверенного | step-up; binds pending identity key; push |
| POST | `/v1/devices/{id}/reject` | отклонение | notify |
| POST | `/v1/devices/{id}/revoke` | отзыв | step-up для revoke-all; удалить prekeys/envelopes |
| POST | `/v1/devices/revoke-all` | отозвать все | step-up; keep current? см. flow |
| POST | `/v1/devices/{id}/keys` | загрузить prekeys | public only; signatures |
| GET | `/v1/devices/resolve?routing_id=...` | manual pairing по opaque routing id | без phone/name/contacts; primary OTK consumed; возвращает account/device id, primary bundle и metadata всех active devices аккаунта (для multi-device fan-out) |
| GET | `/v1/devices/{id}/identity` | account/device/identity card для header authentication | без prekeys/OTK; только active target |
| GET | `/v1/devices/{id}/bundle` | prekey bundle для инициатора | one-time prekey consumed atomically |
| POST | `/v1/devices/{id}/keys/replenish` | очередь пополнения | no private |
| POST | `/v1/push-tokens` | регистрация токена | encrypted; no content |
| DELETE | `/v1/push-tokens/{id}` | удалить | |
| GET | `/v1/devices/{id}/attestation` | статус risk (не токен) | policy |

### Relay

| Метод | Путь | Назначение | Примечания |
|---|---|---|---|
| POST | `/v1/relay/envelopes` | поставить envelope | auth; `Idempotency-Key`; TTL ≤7d; no sender stored |
| GET | `/v1/relay/envelopes` | pull для device | no sender; ETag/cursor? cursor opaque |
| POST | `/v1/relay/envelopes/{id}/ack` | подтвердить получение | delete immediately |
| GET | `/v1/relay/ws` | WebSocket ticket | short-lived single-use; ciphertext only |
| GET | `/v1/relay/quota` | лимиты | no content |

Envelope upload request (JSON): `{id, recipient_routing_id, ciphertext,
ttl_seconds}`; `id` — UUIDv4/idempotency key, `ciphertext` — base64url opaque
bytes, `ttl_seconds` — 60..604800. Base64 не меняет модель угроз; лимит
считается по decoded bytes, сервер не сохраняет base64 как текст.

Response: `201 {envelope_id, created_at, expires_at}`; `200` при
идемпотентном повторе; `409` при reuse id для другого recipient; `413` при
превышении; `429` quota. `401/403` без деталей.

Pull: `200 {items:[{id,ciphertext(base64url),size,created_at,expires_at}]}`;
максимум 50/100; ciphertext opaque. Ack идемпотентен: повторный ack → 204.
После ack запись удалена. TTL проверяется на каждом чтении и sweeper.

**Client E2E frame v1.** Внутри opaque field клиент несёт
`{v,kind,from:{account_id,device_uuid,signal_device_id,routing_id},sent_at,
signal:{type,ciphertext}}`. Это sender address, необходимый получателю для
выбора libsignal-сессии. Relay обязан считать поле opaque и не парсить/не
логировать/не сохранять sender; он уже знает отправителя транзитно из
аутентификации. Это **не sealed sender** (`DEV-008`). Получатель проверяет
`account_id/device_uuid/signal_device_id/routing_id` и identity key по
`GET /v1/devices/{device_uuid}/identity` до отображения plaintext.

### Аккаунт и приватность

| Метод | Путь | Назначение |
|---|---|---|
| DELETE | `/v1/account` | удаление; step-up; удаляет auth/devices/keys/push/envelopes |
| GET | `/v1/account/export` | локальные данные нельзя экспортировать с сервера; endpoint возвращает только metadata (опционально) |
| POST | `/v1/account/sessions/revoke-all` | отозвать все сессии |
| POST | `/v1/account/settings/notifications` | вкл/выкл push (generic) |
| GET | `/v1/account/privacy` | retention/policy, no message history |
| POST | `/v1/account/history/delete` | **локальная операция**; серверный endpoint отсутствует |
| POST | `/v1/account/recovery-codes/rotate` | step-up; replaces all 10 codes, returns `{count}` |
| POST | `/v1/account/totp/reset` | step-up `totp.reset`; new secret + new TOTP code; replaces secret |
| POST | `/v1/account/passkeys/begin` | step-up `passkey.add`; excluded existing credentials; one-time flow |
| POST | `/v1/account/passkeys/complete` | WebAuthn registration; adds a backup passkey without replacing existing ones |
| GET | `/v1/account/passkeys` | list own passkey metadata incl. encrypted label; no credential id/public key |
| PATCH | `/v1/account/passkeys/{id}` | rename label 1..64; KMS-encrypted at rest; no step-up |
| DELETE | `/v1/account/passkeys/{id}` | step-up `passkey.remove`; last passkey cannot be removed |

Серверный endpoint для удаления локальной истории не создаётся, потому что
сервер не знает о ней; удаление выполняет клиент локально.

### Contact discovery (не v1.0; контракт v1.1)

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/v1/discovery/epoch` | epoch, ключ/параметры Bloom, подпись |
| POST | `/v1/discovery/evaluate` | blinded OPRF queries |
| GET | `/v1/discovery/filter` | signed Bloom filter (по требованию; rate limit) |
| POST | `/v1/contacts/resolve` | единичный ручной поиск (v1.0?) — решение |

В v1.0 импорт контактов и массовый discovery отключены. Ручное добавление
одного идентификатора может реализовываться через отдельный rate-limited
endpoint; он раскрывает серверу один номер, но не адресную книгу. Для v1.0
рекомендуется приглашение по ссылке/username без телефонной книги; scope
решения должен быть утверждён privacy review. См. DEV-002.

## 5.3 Модель данных

### 5.3.1 Accounts DB (PostgreSQL 16+)

Только метаданные аккаунтов и публичные ключи. Нет сообщений.

```sql
CREATE TABLE accounts (
  id                    uuid PRIMARY KEY,
  phone_enc             bytea NOT NULL,        -- KMS envelope ciphertext
  phone_hmac            bytea NOT NULL UNIQUE, -- HMAC-SHA256(E.164), KMS key
  phone_key_id          text NOT NULL,
  status                text NOT NULL CHECK (status IN ('pending','active','deleting','deleted')),
  created_at            timestamptz NOT NULL DEFAULT now(),
  activated_at          timestamptz,
  deleted_at            timestamptz,
  display_name_enc      bytea,                 -- optional; client-provided, encrypted
  discovery_enabled     boolean NOT NULL DEFAULT false,
  last_seen_at          timestamptz,
  CHECK (phone_key_id <> '')
);
```

`display_name_enc` — если появится; по умолчанию сервер не хранит имя. Для
v1.0 имя локальное; поле можно не использовать. Не хранить email/адрес/
контакты.

```sql
CREATE TABLE devices (
  id                    uuid PRIMARY KEY,
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  routing_id            bytea NOT NULL UNIQUE,   -- 128-bit random, opaque
  signal_device_id      smallint NOT NULL CHECK (signal_device_id BETWEEN 1 AND 127),
  registration_id       integer NOT NULL,
  identity_key_pub      bytea NOT NULL,          -- public only
  dpop_key_jwk          jsonb NOT NULL,          -- public JWK, P-256
  dpop_thumbprint       text NOT NULL,
  platform              text NOT NULL CHECK (platform IN ('android','ios')),
  device_name_enc       bytea,                   -- PII; encrypted
  app_version           text,
  status                text NOT NULL CHECK (status IN ('pending','active','revoked')),
  trusted_at            timestamptz,
  last_seen_at          timestamptz,
  push_token_enc        bytea,                   -- KMS envelope ciphertext
  push_provider         text CHECK (push_provider IN ('fcm','apns')),
  attestation_state     text NOT NULL DEFAULT 'unknown',
  created_at            timestamptz NOT NULL DEFAULT now(),
  revoked_at            timestamptz,
  UNIQUE (account_id, signal_device_id)
);
```

Identity private keys никогда не загружаются. Сервер не может проверить, что
клиент действительно владеет identity private key; это обеспечивается
протоколом (сообщения подписаны) и safety numbers. При регистрации device
подписывает заявление о владении DPoP-ключом; identity key проверяется
косвенно при handshake.

```sql
CREATE TABLE device_prekeys (
  device_id             uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind                  text NOT NULL CHECK (kind IN ('otk','signed','kyber')),
  key_id                integer NOT NULL,
  public_key            bytea NOT NULL,
  signature             bytea,                   -- signed/kyber
  uploaded_at           timestamptz NOT NULL DEFAULT now(),
  consumed_at           timestamptz,
  PRIMARY KEY (device_id, kind, key_id)
);
```

Одноразовые prekeys выдаются атомарно (`UPDATE ... WHERE consumed_at IS NULL
RETURNING`); клиент пополняет. Сервер не хранит private prekeys. Лимит
количества на device.

```sql
CREATE TABLE webauthn_credentials (
  id                    uuid PRIMARY KEY,
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  credential_id         bytea NOT NULL UNIQUE,
  public_key            bytea NOT NULL,
  sign_count            bigint NOT NULL DEFAULT 0,
  transports            jsonb NOT NULL DEFAULT '[]'::jsonb,
  aaguid                bytea,
  device_type           text,
  backed_up             boolean NOT NULL DEFAULT false,
  label_enc             bytea,
  label_key_id          text,
  created_at            timestamptz NOT NULL DEFAULT now(),
  last_used_at          timestamptz
);

CREATE TABLE totp_secrets (
  account_id            uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  secret_enc            bytea NOT NULL,
  key_id                text NOT NULL,
  last_used_step        bigint,
  enrolled_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE recovery_codes (
  id                    uuid PRIMARY KEY,
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash             text NOT NULL,           -- Argon2id encoded hash
  used_at               timestamptz,
  created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE attestation_replays (
  token_hash            bytea PRIMARY KEY,       -- SHA-256(attestation token)
  expires_at            timestamptz NOT NULL     -- now + 10 min
);

CREATE TABLE recovery_requests (
  id                    uuid PRIMARY KEY,
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  secret_hash           bytea NOT NULL,          -- SHA-256(claim_secret)
  status                text NOT NULL CHECK (status IN ('pending','claimed','cancelled')),
  requested_at          timestamptz NOT NULL,
  not_before            timestamptz NOT NULL,    -- requested_at + 72h
  expires_at            timestamptz NOT NULL,    -- requested_at + 7d
  claimed_at            timestamptz,
  cancelled_at          timestamptz,
  CHECK (not_before > requested_at AND expires_at > not_before)
);

CREATE TABLE refresh_sessions (
  id                    uuid PRIMARY KEY,
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id             uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  family_id             uuid NOT NULL,
  token_hash            bytea NOT NULL UNIQUE,   -- SHA-256
  dpop_thumbprint       text NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  expires_at            timestamptz NOT NULL,
  used_at               timestamptz,
  revoked_at            timestamptz
);
```

Refresh token plaintext не хранится; `used_at` используется для reuse
detection. TTL 30 дней; access 2 минуты.

```sql
CREATE TABLE pending_device_approvals (
  id                    uuid PRIMARY KEY,
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id             uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  nonce                 bytea NOT NULL,
  short_code_hash       bytea NOT NULL,
  expires_at            timestamptz NOT NULL,
  approved_by_device_id uuid REFERENCES devices(id),
  state                 text NOT NULL CHECK (state IN ('pending','approved','rejected','expired')),
  created_at            timestamptz NOT NULL DEFAULT now()
);
```

```sql
CREATE TABLE audit_events (
  id                    bigserial PRIMARY KEY,
  occurred_at           timestamptz NOT NULL DEFAULT now(),
  event_type            text NOT NULL,          -- auth.login, device.revoke, account.delete...
  account_id            uuid,                   -- pseudonymous; nullable after delete
  actor_device_id       uuid,
  request_id            text,
  outcome               text NOT NULL,
  metadata              jsonb NOT NULL DEFAULT '{}'::jsonb, -- no PII/content
  prev_hash             bytea,
  entry_hash            bytea NOT NULL
);
```

Audit metadata whitelist; не логировать phone, push token, ciphertext,
recovery code, IP (или только salted hash с коротким сроком). Append-only
права; доступ через сервис. Retention policy.

```sql
CREATE TABLE rate_limits (
  key_hash              bytea NOT NULL,
  window_start          timestamptz NOT NULL,
  counter               integer NOT NULL,
  expires_at            timestamptz NOT NULL,
  PRIMARY KEY (key_hash, window_start)
);
```

Rate limits не содержат PII в plaintext; key hash = HMAC(account/ip, key).
Можно заменить Redis, но не хранить дольше окна.

### 5.3.2 Relay DB (отдельный PostgreSQL-кластер)

Здесь **только** envelopes. Нет FK на accounts (намеренно: relay не знает
аккаунты). Нет sender. Нет таблиц messages/chats/files/contacts.

```sql
CREATE TABLE offline_envelopes (
  id                    uuid PRIMARY KEY,        -- client-generated, idempotency key
  recipient_routing_id  bytea NOT NULL,          -- opaque device routing id
  ciphertext            bytea NOT NULL,
  size                  integer NOT NULL CHECK (size = octet_length(ciphertext) AND size > 0 AND size <= 1048576),
  created_at            timestamptz NOT NULL DEFAULT now(),
  expires_at            timestamptz NOT NULL,
  ack_state             text NOT NULL DEFAULT 'pending' CHECK (ack_state IN ('pending','acked')),
  CHECK (expires_at > created_at),
  CHECK (expires_at <= created_at + interval '7 days')
);

CREATE INDEX offline_envelopes_route_expiry
  ON offline_envelopes (recipient_routing_id, expires_at);
```

- `id` генерируется клиентом; сервер проверяет, что тот же id не принадлежит
  другому routing id (иначе конфликт). При повторной загрузке возвращает
  существующую запись; для чужого id — 409 без деталей.
- `ack_state` нужен для аудита/идемпотентности? Требование «удаление после
  ack» — при ack строка удаляется немедленно, состояние не остаётся. Чтобы
  ack был идемпотентным, можно хранить короткоживущий tombstone (≤1 час) с
  только id+hash, но это дополнительный след. Проще: ack возвращает 204 и при
  отсутствии строки (повтор) 204; это неотличимо от уже удалённого. `ack_state`
  в requirements — логическое поле; в v1.0 физически мы удаляем строку и не
  храним sender/ack history. Если нужен ack_state для отчётности, он не должен
  содержать ciphertext и живёт ≤1 час. См. DEV-007.
- Индекс только по routing+expiry (операционный). Он не позволяет искать по
  содержимому/sender; не является «индексацией envelope» в смысле product
  requirements.
- Партиционирование по `created_at` (daily) и/или hash routing id для
  масштабирования; retention partition drop после 7 суток. Партиции не
  бэкапятся. 
- Backup/PITR: **выключены**. `archive_mode=off`, no snapshots, no logical
  dumps, no replica to backup region. Репликация для HA допустима только в
  пределах region и без сохранения в backup. При миграции/обновлении
  использовать rolling restart, не dump.
- TTL sweeper: каждые 60 секунд `DELETE ... WHERE expires_at < now()`; alarm
  lag > 5 минут; partition drop. На каждом узле/подключении. 
- Envelope id не логируется; метрики только агрегаты.

### 5.3.3 Чего нет в схеме

Нет таблиц: `messages`, `message_content`, `chats`, `conversations`,
`contacts`, `contact_graph`, `attachments` (на сервере), `search_index`,
`backup`, `media`. Любая попытка добавить такую таблицу — архитектурный
инцидент/изменение product scope. CI проверяет отсутствие запрещённых имён и
наличие CHECK TTL/лимита.

### 5.3.4 Contact discovery DB (v1.1)

Отдельный сервис/БД: `discovery_directory(phone_hmac, epoch, oprf_eval)`? 
Для OPRF+Bloom не требуется хранить client queries. Сервер хранит только
зарегистрированные phone hmac и OPRF-выходы для Bloom; не contact graph.
Данные клиентов не смешиваются с аккаунтами. В v1.0 отсутствует.
