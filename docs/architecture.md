# 2. Архитектура

> **Pivot 2027-01-01:** целевая модель меняется с одного глобального сервиса
> на self-hosted сервер у каждой организации. Разделы ниже описывают
> централизованную модель; перед beta их нужно пересмотреть под per-org
> trust boundary. См.
> [self-hosted-architecture.md](self-hosted-architecture.md).

## 2.1 Инварианты архитектуры

1. **Content plane и account plane разделены физически.** Account plane хранит
   users/devices/public keys/auth metadata. Content plane (relay) хранит только
   зашифрованные envelopes и не имеет account/cipher таблиц. Их можно
   компрометировать независимо; компрометация relay не даёт расшифровать
   переписку.
2. **Relay не хранит отправителя.** В API аутентифицируется устройство
   отправителя (для rate limiting и privacy/anti-abuse), но sender не входит в
   server metadata envelope и не записывается в relay-БД. Client E2E frame v1
   (внутри opaque ciphertext поля) несёт sender address для получателя; relay
   обязан его не парсить/не логировать/не сохранять (не sealed sender, C-03).
   В транзитной памяти процесса sender существует на время запроса.
   Долгосрочная связь sender→recipient не создаётся.
3. **Истории нет.** Relay-запись — транспортный envelope с `expires_at`.
   Отдельной `messages`/`chats`/`contacts` таблицы нет нигде. Relic-поля
   (sender, subject, plaintext, filename) отсутствуют в схеме.
4. **Envelopes не бэкапятся.** Relay-кластер имеет отключённые backup/PITR.
   Аккаунтные данные и публичные ключи бэкапятся, envelopes — нет.
5. **Ключи расшифровки отсутствуют у сервера.** Сервер хранит публичные
   prekeys/identity keys и серверные auth-секреты (TOTP, recovery hashes,
   refresh hashes) в KMS-защищённом виде. Это не ключи сообщений.
6. **Stateless API + stateless WebSocket edge.** Долговременное состояние —
   PostgreSQL account и relay, KMS, audit storage. Серверы приложений не хранят
   содержимое на локальном диске.
7. **Мобильный клиент — offline-first.** Сеть нужна для обмена E2EE-
   сообщениями и ключами; UI не зависит от постоянного соединения.
8. **Любой ключ на диске клиента hardware-wrapped.** См. crypto spec.

## 2.2 Контекст (C4 Level 1)

```mermaid
flowchart LR
  U[Пользователь] --> APP[Android / iOS приложение]
  APP -->|HTTPS/WSS TLS 1.3, pinning| EDGE[Edge: WAF, DDoS, TLS]
  EDGE --> API[API Gateway]
  API --> AUTH[Auth / Account Service]
  API --> RELAY[Relay Service]
  API --> PUSH[Push Service]
  API --> DISC[Contact Discovery]
  AUTH --> KMS[(KMS/HSM)]
  AUTH --> ADB[(Accounts DB)]
  RELAY --> RDB[(Relay DB, no backup)]
  PUSH --> FCM[FCM]
  PUSH --> APNS[APNs]
  FCM --> APP
  APNS --> APP
  DISC --> DDB[(Phone-hash directory)]
  AUTH --> AUD[(Audit storage)]
  OPS[On-call / SRE] --> OBS[OTel, metrics, traces, logs]
  API --> OBS
  RELAY --> OBS
  AUTH --> OBS
  ADMIN[Admin plane, SSO+mTLS] -.-> AUD
  ADMIN -.-> AUTH
```

Границы доверия:

- **T0. Не доверяем:** сеть, edge-провайдер, FCM/APNs, SMS-провайдер, любой
  серверный сервис, администратор с доступом к БД, облачный провайдер.
- **T1. Ограниченно доверяем:** KMS/HSM как корень ключей; приложение на
  устройстве с корректным SE/TEE; аппаратные аттестации.
- **T2. Доверяем:** криптографические примитивы и проверенные библиотеки
  (libsignal, TLS, SQLCipher, платформенный CSPRNG), но с проверкой версий/SBOM.
- **Не доверяем:** компрометированному устройству с root/jailbreak; оно может
  читать расшифрованные данные в памяти, пока приложение разблокировано.

## 2.3 Компоненты (C4 Level 2)

### Edge / API Gateway

- TLS-терминация 1.3, HSTS, OCSP stapling, TLS certificates через ACME/CA.
- WAF, DDoS, лимиты размера body, IP rate limiting, bot management.
- Маршрутизация `/v1/*` в auth/relay/push; `/v1/ws` в relay WebSocket.
- Проверка access JWT (только сигнатура/audience/exp/`cnf` для DPoP) без
  доступа к сообщениям; передача mTLS-сертификата сервисам.
- Запрет HTTP; отдельный health endpoint только внутри сети.
- Не логирует body/ciphertext/query; access logs с request id и статусом,
  IP хранится ограниченно (см. retention). Edge provider должен поддерживать
  configurable log retention; PII минимизируется.
- В v1.0 один primary region для auth; edge может иметь PoPs (CDN/WAF).

### Auth / Account Service

Ответственности:

- аккаунты (E.164 → encrypted phone + HMAC lookup);
- WebAuthn credentials и challenges;
- TOTP enrollment/verification, recovery codes;
- sessions, refresh families, DPoP binding, step-up grants;
- devices, per-device public prekeys, pending device approvals;
- push token registration (encrypted);
- account deletion/crypto-erasure of server auth metadata;
- audit-события (без контента).

Не хранит и не обрабатывает ciphertext сообщений. Не имеет доступа к приватным
ключам устройств. Не имеет доступа к relay-БД.

### Relay Service

- приём envelope от аутентифицированного устройства;
- проверка TTL (`expires_at ≤ created_at + 7d`), размера, rate limit;
- запись в relay-хранилище без sender и без индексации контента;
- выдача envelopes получающему устройству (long-poll/WS/pull);
- ack → удаление; TTL-sweeper; anti-replay/duplicate handling;
- generic wake через Push Service;
- WebSocket-канал не хранит сообщения после отправки, при обрыве клиент
  забирает envelopes через API; между relay-инстансами wake-fan-out идёт через
  PostgreSQL LISTEN/NOTIFY (`PostgresWakeBus`), payload — только routing id;
- internal drain hook (`/internal/relay/drain`) принимает подписанный
  one-time internal JWT от auth и удаляет все envelopes по routing id при
  отзыве устройства/удалении аккаунта; endpoint не публикуется edge и
  защищён mTLS/service mesh;
- метрики: размер очереди, возраст, просрочки, ошибки доставки. Без sender и
  без envelope id в логах/трейсах (только сэмплированные агрегаты).

### Push Service

- принимает внутренний вызов «разбудить device routing id» (без ciphertext);
- хранит зашифрованный push token в account DB (не в relay DB);
- формирует минимальный payload: FCM data `{t:"wake"}` или APNs
  `content-available` + generic alert (см. mobile.md);
- throttle/coalesce; не передаёт sender, message id, count, текст, вложение;
- не имеет API для чтения сообщений. Push-провайдер видит только routing token
  и generic payload.

### Contact Discovery Service (v1.1, DEV-002)

Проектируемый протокол: OPRF (RFC 9497) + аутентифицированный Bloom filter
OPRF-выходов, с rate limit и attestation. Сырые номера не покидают устройство;
сервер не должен узнавать, какие контакты совпали. В v1.0 сервис и endpoint
отсутствуют. Ручное добавление по одному номеру — явное действие пользователя.

### Admin / Audit Service

- отдельный control plane, SSO + WebAuthn/security key + mTLS, JIT-доступ;
- read-only метаданные, без доступа к ciphertext (break-glass к relay запрещён
  для support; доступ к БД только через approved runbook и четыре глаза);
- audit log append-only, целостность хеш-цепочкой/HMAC, 365 дней;
- изменение конфигурации TTL, feature flags, key rotation — только через
  change management с аудитом;
- support не может читать переписку, потому что её нет в открытом виде и
  сервер не имеет ключей.

### Хранилища

| Store | Назначение | Backup | Шифрование | TTL отвязан |
|---|---|---|---|---|
| Accounts DB (PostgreSQL) | users, devices, public keys, auth metadata, audit | PITR + snapshots | disk encryption + KMS column encryption для секретов | account lifecycle |
| Relay DB (PostgreSQL, отдельный кластер) | offline_envelopes | **off**: no snapshots, no PITR, no WAL archive, no logical backups | disk + TLS; ciphertext E2EE | ≤ 7 суток |
| KMS/HSM | KEK, HMAC keys, JWT signing key | managed by provider | HSM | rotation |
| Audit object storage | audit events, deletion evidence | retention lock | SSE-KMS | 365 дней (или policy) |
| Client SQLCipher | локальная история | **off**: OS backup excluded | SQLCipher DEK wrapped by SE/Keystore | 7 суток |
| Client Keychain/Keystore | wrapping keys, identity key wrap, TOTP secret, DPoP key | excluded/limited | hardware-backed | session/account |

`offline_envelopes` — единственная таблица, содержащая ciphertext сообщений.
Она физически находится в Relay DB. В Accounts DB нет столбцов для ciphertext
сообщений, файлов, сообщений, чатов, контактов.

## 2.4 Потоки данных

### 2.4.1 Отправка 1:1 сообщения

```mermaid
sequenceDiagram
  participant A as Alice device
  participant AG as API Gateway
  participant RT as Relay
  participant RDB as Relay DB
  participant PS as Push
  participant B as Bob device

  A->>AG: POST /v1/relay/envelopes (DPoP, envelope)
  AG->>RT: authenticated request
  RT->>RT: validate size/TTL/idempotency; quota
  RT->>RDB: INSERT envelope (no sender)
  RT->>PS: wake(Bob routing id) [no content]
  PS->>B: FCM/APNs generic signal
  RT-->>A: 202 {envelope_id, expires_at}
  B->>AG: GET /v1/relay/envelopes (DPoP)
  AG->>RT: pull for routed device
  RT->>RDB: SELECT by recipient; no sender
  RT-->>B: ciphertext bytes
  B->>B: decrypt via libsignal; persist local; decrypt attachment as needed
  B->>AG: POST /v1/relay/envelopes/{id}/ack (DPoP)
  AG->>RT: ack
  RT->>RDB: DELETE
  B->>B: send E2EE delivery receipt (optional, separate envelope)
```

- Envelope id генерируется клиентом (UUIDv4/128-bit random) для идемпотентности.
  Сервер принимает тот же id только от того же device и возвращает
  существующий результат; при истёкшем/удалённом id создаётся новая запись
  (дубликаты на прикладном уровне отсекаются message id в E2EE payload).
- Sender не хранится. Сообщение может быть отправлено только при наличии
  E2EE-сессии; сервер не умеет перепаковывать/расшифровывать.
- Multi-device: клиент получает список устройств получателя и шифрует
  отдельный envelope на каждое; сервер не делает fan-out по смыслу, он лишь
  принимает адресованные envelopes. Для нового устройства список ключей
  содержит его новую identity key; старые устройства получают свои envelopes.

### 2.4.2 Офлайн-доставка и TTL

1. Envelope записывается с `created_at=now()`, `expires_at=min(requested,
   created_at+7d)`. `CHECK` в SQL дополнительно запрещает >7d.
2. Push — best-effort; приложение при старте и при получении wake делает pull.
3. Получатель подтверждает ack только после успешной аутентификации E2EE и
   локальной фиксации (transaction commit).
4. Ack удаляет запись. Если ack потерян — повторная доставка допустима,
   клиент дедуплицирует по message id.
5. Sweeper удаляет `expires_at < now()` каждые 60 секунд. Мониторинг следит за
   лагом; retention не зависит от push/WS.
6. Relay не пишет payload в application logs; DB-аудит доступа не включается
   на уровне строк. Backup/PITR отключён.

### 2.4.3 Регистрация

1. `POST /v1/registration/start` (phone). Сервер валидирует E.164, создаёт
   challenge, отправляет SMS через провайдера. Ответ одинаков для нового и
   существующего номера (account enumeration mitigation). Ограничения по
   телефону/IP/устройству.
2. `POST /v1/registration/verify` → одноразовый registration ticket.
3. `POST /v1/auth/webauthn/register/begin` + `complete`: passkey создаётся в
   authenticator; сервер сохраняет public key/credential id.
4. `POST /v1/auth/totp/enroll` + confirm: TOTP secret генерируется клиентом,
   передаётся по TLS, шифруется KMS data key; сервер хранит ciphertext.
5. `POST /v1/auth/recovery-codes` — клиент генерирует коды, сервер получает
   только Argon2id-хеши; коды показываются один раз.
6. `POST /v1/registration/complete` регистрирует первое устройство (публичные
   identity/prekeys + device auth key), активирует аккаунт. Первое устройство
   считается доверенным, только если пройдены SMS+passkey+TOTP+recovery codes.

SMS не используется для обычного входа. SMS fallback после подтверждения
passkey/TOTP не реализован. Аварийный recovery при утрате обоих факторов
реализован: 2 recovery codes + phone → request; 72h delay; SMS warning и
trusted-device cancel; claim отзывает устройства/сессии, drains relay и
сбрасывает account в pending для нового enrollment (см. RB-19).
Пофакторный recovery: потерян passkey → TOTP + recovery code → recovery ticket →
новый passkey (старые удаляются); потерян TOTP → passkey assertion + recovery
code → recovery ticket → новый TOTP. Recovery ticket одноразовый, 5 мин.

### 2.4.4 Вход и новое устройство

1. Discoverable passkey assertion (`POST /v1/auth/webauthn/login/options` без
   username; userHandle определяет аккаунт) → `POST .../verify`.
2. TOTP verify (обязателен). Попытки лимитируются, код одноразовый в окне.
3. Устройство создаёт hardware-backed DPoP-ключ и device identity keys,
   отправляет публичные части; сессия получает scope `device:pending`.
4. Сервер создаёт `pending_device_approval` и отправляет generic push на
   доверенные устройства.
5. На доверенном устройстве пользователь видит short-code/fingerprint и
   подтверждает операцию step-up (passkey UV + TOTP). Сервер проверяет, что
   approve относится к той же identity key, что и pending device, и подписан
   доверенным устройством.
6. Только после approve new device получает `active` и pull envelopes. История
   не передаётся. Опция «перенести историю» отсутствует; если продукт захочет
   encrypted backup — отдельное решение и отдельный scope.

При утрате всех доверенных устройств recovery выполняется recovery-кодами +
TOTP/passkey, с 72h задержкой, уведомлением всех устройств и возможностью
отменить; это осознанный компромисс между доступностью и строгостью
new-device approval. Детали и residual risk — в threat model.

### 2.4.5 Step-up

Чувствительные действия: удаление аккаунта, удаление всей истории, отзыв всех
устройств, отзыв recovery-кодов, смена TOTP, добавление нового устройства,
доступ к push token, экспорт данных (если появится). Требуется:
WebAuthn assertion с `userVerification=required`, TOTP, свежий `step_up_token`
(5 минут, audience/action-bound, DPoP-bound, one-time). Токен нельзя
использовать для другого действия. При повторной проверке TOTP тот же
time-step запрещён.

### 2.4.6 Удаление аккаунта

1. step-up.
2. Помечаем аккаунт `deleting`, отзываем все refresh families, DPoP-сессии,
   устройства; удаляем prekeys, pending approvals, passkeys, TOTP secret,
   recovery hashes, push tokens.
3. Удаляем/крипто-стираем phone ciphertext и HMAC mapping. Немедленно
   прекращаем доставку envelopes (и удаляем их по routing ids).
4. Audit: минимальное событие `account.deleted` с timestamp и pseudonymous
   deletion id; без телефона/имени. Срок — policy (например 365 дней).
5. Пользователю показывается срок и подтверждение. Юридические/финансовые
   данные, если появятся, — отдельный регламент; в v1.0 нет платежей.

## 2.5 Мультиустройство и маршрутизация

- Account имеет N devices; каждый device имеет:
  - opaque `routing_id` (128-bit random, не производный от account id);
  - `device_id` (UUID) для управления;
  - auth DPoP public key (P-256);
  - Signal identity public key + signed prekey/kyber/one-time prekeys;
  - `status` (pending/active/revoked).
- Клиент получает device list только после аутентификации. Список устройств
  раскрывает метаданные (сколько устройств у получателя), но это необходимо
  для E2EE fan-out. Сервер не получает список чатов.
- Новое устройство не получает старые envelopes: они были адресованы старым
  device id/routing id или уже удалены. Это by design.
- Отзыв устройства: server revokes session/refresh/DPoP; удаляет prekeys;
  envelopes, адресованные устройству, удаляются (или перестают выдаваться) —
  недоставленное не должно оставаться. Доверенные устройства получают
  уведомление. Устройство не может снова стать active без нового approval.
- Историю между устройствами не синхронизируем. Кто-то из устройств может
  иметь свою независимую локальную историю 7 суток.

## 2.6 Мультирегиональность, отказоустойчивость, DR

### v1.0 (single account region, multi-AZ)

- Stateless API/WS pods в ≥2 AZ; Aurora/PostgreSQL Multi-AZ для accounts.
- Relay DB — отдельный кластер multi-AZ, synchronous replica; backup/PITR
  disabled. Ack/delete реплицируется; TTL enforcement на всех узлах.
- KMS multi-AZ.
- Region failure: account RPO ≤ 5 min (PITR), RTO ≤ 30 min; envelopes не
  восстанавливаются by design; sender retry из локальной записи.
- Push provider outage: generic push теряется, доставка выполняется pull/WS
  при следующем контакте. SLO push не влияет на сохранность.

### v1.1+ (multi-region)

- Auth/Account: active-active read, single-writer per account region with
  conflict-free routing; или active-passive с Aurora Global Database.
- Relay: home-region на устройство; envelopes не реплицируются между
  регионами. При region failure device re-registers/re-homes; недоставленные
  envelopes теряются (sender retry). Альтернатива — глобальный relay с
  репликацией для HA, но тогда backup-политика должна быть явно запрещена;
  это отдельное решение.
- TTL и sweeper обязательны в каждом регионе; мониторинг глобальный.
- Данные account plane могут реплицироваться только в разрешённые регионы
  (data residency). Envelopes — нет.

### DR-таблица

| Данные | RPO | RTO | Восстановление |
|---|---|---|---|
| account/users/devices/public keys | ≤ 5 мин | ≤ 30 мин | PITR + snapshots accounts DB |
| auth secrets (KMS) | 0 (HSM backed) | provider SLO | KMS replication/restore |
| envelopes | N/A (не восстанавливаются) | N/A | нет; sender retry |
| локальная история | N/A | N/A | нет; устройство/пользователь |
| audit | ≤ 15 мин | ≤ 24 ч | immutable backup/retention lock |

История переписки при DR не восстанавливается by design. Это нужно явно
сообщить продукту и поддержке.

## 2.7 Сетевая и инфраструктурная безопасность

- Public ingress: только 443/TCP, TLS 1.3; 80 закрыт/redirect отсутствует.
- mTLS между gateway и сервисами; service mesh identity (SPIFFE) или
  short-lived certs; сетевые политики deny-all по умолчанию.
- PostgreSQL/Redis/KMS доступны только из private subnets, security groups;
  нет публичных IP.
- Secrets: External Secrets/KMS; no env secrets в CI; OIDC federation;
  короткоживущие credentials.
- IaC (Terraform) с remote state в encrypted bucket, state locking, code review,
  drift detection, `terraform plan` в CI, manual approval на `apply`.
- Контейнеры: distroless, non-root, read-only FS, seccomp/AppArmor, cosign
  signing, admission policy.
- Supply chain: pinned versions, lockfiles, SBOM, SLSA provenance, dependency
  review, renovate/dependabot с security SLA.
- Админ-доступ: SSO + hardware WebAuthn, no shared accounts, session recording
  (без содержимого БД) и audit.
- DDoS/WAF: provider + app-level quotas; never trust client-supplied identity.
- Сеть мобильных клиентов: certificate pinning; proxy detection is not a
  security boundary (user may use corporate proxy); pinning failure = hard fail.

## 2.8 Наблюдаемость

- OpenTelemetry SDK; traces sample ratio configurable. Attributes: route,
  status, latency, region; **no** phone, account id? Account id pseudonymous
  may be used for debugging auth with consent? Better use hashed id and no
  envelope id. No request body, no query PII, no headers with tokens.
- Metrics: requests, errors, latency histograms, DB latency, queue depth,
  envelope age, expiry lag, TTL violations, ack latency, push accepted/failed,
  auth failures/ratelimits, KMS errors.
- Logs: structured JSON, no message content/keys/tokens; PII redaction layer;
  retention 14 days for application logs; edge access logs ≤ 7 days, IP masked
  after 24h or stored aggregated.
- Audit: separate immutable stream; not mixed with debug logs.
- Crash reporting: first-party/self-hosted or opt-in; stack traces only, scrub
  paths/usernames, no message content. Crash-free sessions metric computed from
  anonymized install/device IDs (rotating), opt-in semantics documented.

## 2.9 Compromises specific to this architecture

См. [deviations.md](deviations.md). Ключевые:

- **Transport, не история.** Offline queue — encrypted envelopes ≤7d; это
  единственное, что сервер хранит из переписки, и оно удаляется по ack/TTL.
- **Relay loss.** Нет backup envelopes → потеря при сбое; retry.
- **Metadata.** Sender transient, IP/time visible; no sealed sender.
- **Groups, contacts, KT** — вне v1.0.
- **Hardware wrapping** вместо non-exportable X25519.
- **iOS background deletion** — best effort.
- **AGPL** libsignal.
