# Федерация self-hosted серверов (cross-org messaging)

Статус: **проектное решение, 2027-01-01**. Реализованы discovery/allowlist,
подписанные server-to-server запросы, address resolution (`/_federation/v1/resolve`),
remote prekey/device lookup (`/_federation/v1/prekeys`) и server-to-server
envelope delivery (`/_federation/v1/envelopes` + relay internal enqueue).
Локальный device-facing API (`GET /v1/federation/prekeys`,
`POST /v1/federation/envelopes`, `GET /v1/federation/identity`) и own address
API реализованы, как и Android core-методы для prekeys/send/identity.
ChatTransport remote path реализован для текста/receipts и attachments
(sender address в EnvelopeFrame, remote identity на receive); remote-contact
storage/UI добавлены, remote receive, receipts и safety-number проверены
two-transport тестом.
In-process two-server integration test (prekeys + envelope) проходит. Live
two-server test на двух настоящих auth/relay-приложениях с раздельными
PostgreSQL 18, TLS-сертификатами lab CA и реальными подписанными
запросами/ответами проверен в [deploy/federation-lab](../deploy/federation-lab/README.md):
discovery, allowlist, signed resolve, block/unblock, per-peer rate limit,
re-discovery после ротации federation key. Публичный customer DNS/ACME и
полный message/attachment E2E на реальных устройствах ещё не проверены.
On-prem использует отдельный federation signing key (`federation-signing.pem`);
hosted AWS entrypoint использует `KMS_FEDERATION_SIGNING_KEY_ID` (или fallback
на `KMS_SIGNING_KEY_ID`); provisioning отдельного AWS KMS key/IAM вне репозитория.
Peer-signed federation responses реализованы: responder подписывает
тело/request JTI, requester проверяет подпись по peer JWKS.
Per-peer rate limit (`FEDERATION_RATE_LIMIT_PER_MINUTE`, default 120/min)
сохраняет счётчики в `rate_limits`; admin UI показывает key fingerprints,
last_seen/last_error и умеет re-discover/block/allow.
Каждая организация держит свой сервер; пользователи разных организаций должны
переписываться. Глобального сервера/каталога/relay нет.

Это отдельная подсистема, а не флаг в текущем API. Ниже — предлагаемая
архитектура для обсуждения и реализации.

## 1. Решения и ограничения

- один универсальный Android APK, подключающийся к серверу своей организации;
- домены и TLS — домены заказчиков;
- серверы должны быть доступны из интернета для федерации; air-gapped режим
  несовместим с cross-org;
- iOS не поставляется (нет Apple-аккаунтов);
- SMS и push на pilot отсутствуют; доставка через WebSocket/pull, когда
  приложение запущено/foreground;
- локальный KMS (master-key file) на pilot; HSM/customer KMS до production;
- web admin UI обязателен;
- single-node Docker Compose на pilot; Kubernetes/HA — позже.

## 2. Идентичность и адреса

Пользователь получает адрес вида:

```text
localpart@org-domain
alice@messenger.example.org
```

- `localpart` уникален в пределах своего сервера; его создаёт/приглашает
  администратор;
- `org-domain` — домен сервера организации, а не `tesseramsg.com`;
- глобального реестра пользователей нет;
- поиск пользователей по другим организациям отсутствует: добавить контакт
  можно по адресу, QR или приглашению;
- текущие внутренние `account_id`/`routing_id` остаются техническими
  идентификаторами, но cross-org адресация должна быть по `localpart@domain`
  + device routing id.

Статус 2027-01-01: `accounts.localpart` и invite localpart добавлены;
адрес — `localpart@<org-domain>`, localpart уникален в организации.
Remote-contact model/address resolution API реализованы; Android хранит
remote address и вычисляет Signal safety number по qualified-адресам.

## 3. Discovery

Discovery без глобального каталога:

```text
GET https://<org-domain>/.well-known/tessera-federation.json
```

Документ (пример, не финальная схема):

```json
{
  "version": "tessera-federation/1",
  "domain": "example.org",
  "endpoint": "https://example.org/_federation/v1",
  "server_keys": [
    {"kid": "k1", "alg": "Ed25519", "public_key": "..."}
  ],
  "supported_versions": ["1"]
}
```

- клиент/сервер организации A резолвит домен B по DNS и HTTPS;
- TLS-сертификат домена и федеративный server key — разные вещи: TLS
  защищает канал, server key подписывает федеративные запросы;
- для pilot администратор вручную добавляет домен в allowlist и сверяет
  fingerprint server key по out-of-band каналу; open federation не включаем;
- смена ключа/домена — событие безопасности; ключи публикуются с kid, старые
  должны перекрываться на период ротации;
- DNS/домен могут быть перехвачены/угнаны; safety numbers и allowlist — часть
  митигации.

## 4. Server-to-server trust

- у каждого сервера своя долгоживущая federation key (Ed25519/ECDSA), отдельная
  от JWT signing key;
- исходящие запросы подписываются server key; входящие проверяются по
  опубликованному ключу и allowlist;
- дополнительно — HTTPS/TLS; mTLS можно добавить для enterprise-пилотов;
- подписанный запрос содержит: метод/путь, тело hash, timestamp, nonce/jti,
  idempotency key, версию протокола;
- replay-защита: timestamp window + одноразовый nonce/jti;
- allowlist/deny list доменов в admin UI;
- rate limit per remote domain; отказ и блокировка без раскрытия внутренних
  деталей;
- ключи/сертификаты хранятся в локальном KMS; ротация и backup —
  ответственность организации.

## 5. Потоки

### 5.1 Добавление контакта

1. Alice@A вводит `bob@B` (или сканирует QR/приглашение).
2. Сервер A резолвит B через well-known; проверяет allowlist.
3. A запрашивает у B публичный профиль/устройства/прекей-бандлы Bob.
4. B возвращает данные, подписанные server key; A кеширует с коротким TTL.
5. Клиент A получает устройства/ключи; E2EE-сессия устанавливается обычным
   libsignal flow.

### 5.2 Отправка сообщения

1. Клиент Alice шифрует сообщение под устройства Bob (Signal).
2. Клиент загружает opaque envelope на **сервер своей организации A**;
   адресат — `bob@B` + device routing id.
3. Сервер A видит remote domain B; проверяет allowlist; подписывает
   федеративный запрос и отправляет на endpoint B.
4. Сервер B проверяет подпись A, allowlist, rate limit; сохраняет opaque
   envelope в relay B (TTL ≤ 7 дней, no backup) и будит устройства Bob.
5. Устройства Bob забирают envelope с сервера B.

Если B недоступен, A может удерживать envelope до TTL с retry/backoff.
Никакого общего backup/очереди нет; доставка не гарантируется.

### 5.3 Ответы/receipts

- Bob отправляет receipt на свой сервер B с адресом `alice@A`;
- B форвардит его на A; A доставляет устройствам Alice;
- receipt должен быть аутентифицирован E2EE-слоем; серверы видят только
  метаданные.

### 5.4 Ключи/устройства

- A запрашивает у B prekey bundles для devices Bob;
- B отвечает server-signed;
- remote key change должен приводить к safety-number предупреждению;
- revoke/удаление устройства на B должно инвалидировать его bundle; A должен
  иметь короткий TTL кеша;
- cross-org key transparency отсутствует (см. DEV-006).

## 6. Relay/очереди и приватность

- сервер A не хранит историю; он хранит только временные envelopes до TTL;
- сервер B хранит envelopes для своих пользователей до ack/TTL;
- relay B **не бэкапится**; потеря при сбое — by design;
- в federation-метаданных появляются домены отправителя/получателя, время,
  размер, routing/device ids; это видит как минимум A и B;
- текущий инвариант «relay не хранит user sender» нужно пересмотреть:
  federation transport аутентифицирует **организацию-отправителя**, но не
  обязана хранить конкретного пользователя; user sender остаётся внутри
  E2EE-контента для получателя;
- центрального сервера/наблюдателя нет, но два сервера видят cross-org
  метаданные; это должно быть в threat model и privacy policy;
- cross-org spam/abuse не имеет глобальной модерации: allowlist, domain
  block, rate limits, локальные жалобы.

## 7. Протокол (предварительно)

Под `/_federation/v1/`:

- `GET /meta` — версия, ключи, allowlist-политика? (лучше не раскрывать лишнее);
- `POST /prekeys` — запрос public prekey bundles для набора устройств;
- `POST /envelopes` — приём opaque envelopes (batch, idempotent);
- `POST /receipts` — приём receipts;
- `POST /health` или `GET /health` — доступность;
- отдельный `POST /keys/rotate`/well-known — вне API.

Требования:

- версионирование; минимальная совместимость;
- strict JSON schema, размеры/лимиты;
- idempotency;
- подпись, replay protection;
- никакого plaintext/логов содержимого;
- ошибки не раскрывают внутреннюю топологию;
- метрики по доменам/ошибкам без PII.

Финальные endpoint names/форматы — после ADR и threat model review.

## 8. Клиент

- один universal APK; профиль организации = server URL + org + TLS pin/CA;
- добавление remote contact по `localpart@domain` или QR;
- remote contacts не являются локальными аккаунтами; UI показывает домен;
- клиент не ходит напрямую на сервер B для сообщений (только свой home
  server); это уменьшает раскрытие IP и упрощает NAT/firewall;
- notifications: без push на pilot; WebSocket/pull только в активном
  приложении/foreground; это UX-ограничение;
- safety numbers/QR и key-change warning обязательны и для cross-org;
- при смене домена/ключа федерации — переподключение/предупреждение.

## 9. Admin UI (обязателен)

Минимальный объём для pilot:

- bootstrap первого администратора (CLI one-time token);
- вход администратора (passkey/TOTP; без глобального IdP);
- организация: имя, домен, публичный URL, TLS;
- пользователи: приглашения, блокировка, устройства, revoke, audit;
- федерация: allowlist доменов, fingerprint server key, статус, block;
- локальные ключи: federation key/JWT key/KMS status, ротация (без показа
  секретов);
- backup/restore accounts DB; relay backup off status;
- health/readiness, версия, журнал обновлений;
- support bundle без plaintext/секретов;
- retention/TTL policy.

Admin UI — отдельный web-интерфейс на сервере организации; центрального
admin-сервиса нет.

## 10. Deployment и pilot

Рекомендуемый pilot:

- 2–3 организации с публичными доменами и TLS;
- single-node Docker Compose: reverse proxy + auth + relay + PostgreSQL
  accounts/relay + admin web;
- local KMS master-key file; HSM — до production;
- federation allowlist между пилотными организациями; open federation — нет;
- invite-only; без SMS/push;
- Android signed APK; iOS не поставляется;
- один universal APK.

Pilot-сценарии:

- Alice@A ↔ Bob@B: add contact, key bundle, text, attachment, receipt;
- недоступность B → retry/TTL/понятная ошибка;
- block/allowlist domains;
- admin UI: invite, revoke, federation allowlist, backup;
- проверка, что relay B не имеет backup; A/B не видят plaintext;
- safety number/key change cross-org.

## 11. Решения 2027-01-01

Приняты как baseline для pilot:

1. **Federation mode** — allowlist only; open federation не включаем до
   anti-abuse/audit. Администратор добавляет домен, сверяет fingerprint,
   может заблокировать.
2. **Адресация** — `localpart@org-domain`; localpart admin-assigned,
   lowercase ASCII, 3–32 chars `[a-z0-9._-]`, без leading/trailing separators.
   Смена адреса не переписывает историю; старый адрес становится недействителен.
3. **Internet reachability** — каждый сервер, участвующий в федерации, должен
   иметь публичный HTTPS endpoint. Air-gapped/non-federated режим — отдельная
   опция, не pilot.
4. **Server trust** — HTTPS/TLS + подписанные HTTP-запросы federation key +
   allowlist; mTLS — опционально позже для enterprise.
5. **Admin UI** — минимальный server-rendered web UI на сервере организации;
   без SPA-фреймворка на первом этапе. Функции: bootstrap admin, invites,
   users/devices, federation allowlist, key status/rotation, backup status,
   audit/health.
6. **Federation metadata** — allowlist и server keys хранятся, пока домен
   разрешён; delivery/envelope records — только TTL ≤ 7 дней; никакого
   постоянного архива сообщений/metadata. Логи — 7 дней, без content.
7. **Legal** — DPA/соглашения между организациями, AGPL-поставка и cross-org
   data flows требуют юридического sign-off до внешнего pilot. Инженерное
   допущение: AGPL-совместимая self-hosted поставка; legal может его изменить.
8. **Key transparency** — вне scope pilot; safety numbers/key-change warning
   обязательны для cross-org.

## 12. Этапы реализации

1. **ADR + threat model**: федерация, trust boundary, metadata.
2. **On-prem foundation**: local KMS, no AWS/Twilio/Play/App Attest, Docker
   Compose, admin bootstrap.
3. **Admin UI** минимальный.
4. **Runtime enrollment** Android + per-org TLS/passkeys/Key Attestation.
5. **Federation v1** allowlist: well-known, server keys, prekey/envelope/receipt
   endpoints; тесты на двух серверах.
6. **Pilot**: 2–3 orgs, no SMS/push, Android.
7. **Hardening**: rate limits, key rotation, audit, HSM, HA, open federation
   decision.

До завершения этих этапов нельзя называть cross-org поддержку готовой.
