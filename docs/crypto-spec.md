# 4. Криптографическая спецификация

Статус: проектная спецификация v1.0. Криптографические примитивы не
реализуются в этом репозитории заново: используются проверенные библиотеки и
платформенные API. Любая замена библиотеки/версии/параметров требует
обновления документа и security review.

## 4.1 Криптографический инвентарь

| Назначение | Решение | Примечание |
|---|---|---|
| 1:1 handshake | libsignal (pinned official artifact), PQXDH: 4×X25519 + ML-KEM-1024 (Kyber-1024 wire label), HKDF-SHA256 | Reference test uses libsignal-client 0.110.0; реализованное Android-ядро использует `org.signal:libsignal-android:0.86.5` с Kyber-1024 prekeys. Точная версия — в SBOM. AGPL |
| 1:1 сообщения | libsignal Double Ratchet (X25519 DH ratchet + PQ ratchet, если включён в сборке) | формат и KDF определяются libsignal, не переопределяются |
| Идентичность | Curve25519 identity key, XEdDSA | генерируется на устройстве |
| Prekeys | one-time X25519 prekeys, signed X25519 prekey, signed Kyber/ML-KEM prekey | публичные части на сервере |
| Safety number | `Fingerprint` из libsignal | displayable/scannable; не самописный |
| Вложения | AES-256-GCM (96-bit random nonce) per chunk; 256 KiB chunks; AAD = domain || len(file id) || file id || len(recipient UUID) || recipient UUID || chunk count || index | ключ файла 256-bit CSPRNG, передаётся внутри ratchet-сообщения; Android cap 4 MiB/device, 60 chunks/send |
| Манифест вложения | JSON внутри каждого E2EE chunk-сообщения | message/file id, name, MIME, size, chunk count, key, SHA-256; сервер не видит |
| Локальная БД | SQLCipher 4.x (Android 4.17.0), AES-256-CBC + HMAC-SHA512 (настройки по умолчанию SQLCipher 4) | DEK 256-bit, hardware-wrapped |
| Android wrapping | Android Keystore AES-256-GCM, StrongBox при наличии, TEE hardware-backed обязательно | non-exportable KEK |
| iOS wrapping | Secure Enclave P-256 ECDH → HKDF-SHA256 → AES-256-GCM wrap DEK | SE private key non-exportable |
| DPoP/auth device key | ECDSA P-256 (ES256) в Keystore/SE, hardware-backed; private key non-exportable | отдельный от Signal identity key |
| Access token | JWT ES256, 2 минуты | KMS-backed signing key, `cnf`/DPoP thumbprint |
| Refresh token | 256-bit random opaque, SHA-256 hash в БД, rotation + reuse detection | не JWT |
| Passkey | WebAuthn/FIDO2, ES256/RS256/EdDSA по возможностям authenticator, UV required, discoverable | приватный ключ не покидает authenticator |
| TOTP | RFC 6238, HMAC-SHA1, 6 digits, 30s, ±1 window, replay prevention | секрет генерируется клиентом и хранится на сервере KMS-encrypted |
| Recovery codes | 128-bit random, 10 кодов, Argon2id hashes (m=64 MiB,t=3,p=1), single-use | plaintext только пользователю; 1–2 кода передаются серверу по TLS только в recovery |
| Server secrets | KMS/HSM, envelope encryption AES-256-GCM | TOTP, phone, push tokens, HMAC keys |
| TLS | TLS 1.3 only; X25519/X25519MLKEM768 где доступно, AES-256-GCM/CHACHA20-POLY1305 | cert pinning (SPKI SHA-256) |
| Внутренний transport | mTLS, short-lived certs | service identity |
| RNG | OS CSPRNG (`SecureRandom`/`SecRandomCopyBytes`/`getrandom`) | никаких самописных PRNG |
| Hash | SHA-256/SHA-512; HKDF-SHA256; HMAC-SHA256/512 | по назначению |
| Файлы/кэш | шифрованные thumbnails и chunks; очистка ключей = crypto-erase | plaintext кэш запрещён |

Запрещены: самописные шифры, собственные ratchet-схемы, самописные KDF,
«соль + SHA» вместо пароля, статические/тестовые ключи, ключи в репозитории,
plaintext-логи, key escrow.

## 4.2 1:1 протокол

### 4.2.1 Модель устройства и сессии

- У каждого **device** свой Signal identity key (Curve25519), registration id
  (libsignal) и prekeys. Аккаунт не имеет общей identity key.
- Пара адресуется как `ProtocolAddress(account_service_id, device_id)`.
  `device_id` в libsignal — 1..127. Внутренний UUID устройства не совпадает
  с номером libsignal device id.
- Сессии устанавливаются per-device. При отправке на аккаунт с N
  устройствами клиент шифрует отдельное сообщение для каждого активного
  устройства. Новое устройство не получает прошлые сессии/историю.
- Отправка невозможна без `SessionRecord`; клиент не делает «plaintext
  fallback».

### 4.2.2 Установка сессии (PQXDH)

Инициатор получает от сервера `PreKeyBundle` получателя: registration id,
device id, identity public key, signed prekey + signature, one-time prekey
(если есть), Kyber/ML-KEM prekey + signature. Сервер обязан отдавать bundle
без изменений; подписи проверяются в libsignal. Компромиссованный сервер может
подменить bundle — это обнаруживается safety number/key change, но не для
первого контакта (TOFU, DEV-006).

Закреплённая сборка libsignal (reference test — libsignal-client 0.110.0,
PQXDH присутствует) использует PQXDH: 4 X25519 DH (identity/signed prekey/
one-time prekey/ephemeral) + ML-KEM-1024 encapsulation; HKDF-SHA256 с
доменной сепарацией. Это даёт post-quantum вклад в начальную установку
сессии, но не отменяет необходимость PQ-ratchet и проверки сборки. Клиент
обязан использовать Kyber/ML-KEM prekey; если сборка libsignal не поддерживает
PQXDH, приложение не должно тихо откатываться на классический X3DH — это
блокер релиза.

### 4.2.3 Double Ratchet

- Root key + sending/receiving chain keys; DH ratchet на X25519; chain KDF
  HMAC/HKDF-SHA256; message keys выводятся на сообщение и удаляются после
  использования.
- PFS: компрометация текущих ключей не раскрывает прошлые сообщения.
- Post-compromise security: новый DH ratchet восстанавливает секретность
  после компрометации (с ограничениями, присущими Double Ratchet).
- Out-of-order: skipped message keys с ограниченным окном; превышение —
  ошибка, не бесконечная память.
- Replay: libsignal отклоняет повторное использование message key.
- Прикладной слой: message UUID + монотонный локальный счётчик; дедупликация
  до и после расшифровки. Сервер не гарантирует порядок.

### 4.2.4 Шифрование прикладного payload

Внутри libsignal-сообщения передаётся либо UTF-8 текст, либо JSON chunk
вложения с префиксом `__TESSERA_ATTACHMENT_V1__\n`:

```text
{
  v: 1,
  message_id: uuid,
  file_id: base64url(16),
  file_name: string|null,
  mime_type: string|null,
  sha256: base64url(32),
  plaintext_size: int,
  chunk_count: int,
  chunk_size: 262144,
  recipient_device: uuid,
  file_key: base64url(32),
  index: int,
  ciphertext: base64url(AES-GCM chunk)
}
```

Поля `body`, имена файлов, MIME, размер, ключи вложений — только внутри
E2EE. Внешний envelope содержит только opaque ciphertext, id, routing id
получателя, размер, TTL. Никаких имён/тем/превью. Reply-to, control/typing и
отдельный manifest-message в v1.0 не реализованы; receipts реализованы
(best-effort), manifest повторяется в каждом chunk для независимой проверки и
сборки.

**Multi-device (text).** Сервер возвращает в `resolve` метаданные всех active
устройств получателя; sender устанавливает отдельную Signal-сессию с каждым
устройством (свой prekey bundle/OTK) и загружает отдельный opaque envelope на
каждый `routing_id`. Сессии между устройствами не разделяются; получательские
устройства не узнают друг о друге из протокола. Sender хранит одну локальную
запись message.

Для self-device sync sender получает свой список active devices из
`/v1/devices` (включая `signal_device_id`), устанавливает отдельную Signal-
сессию с каждым другим своим устройством и отправляет E2EE `SyncFrame`
(`__TESSERA_SYNC_V1__`) с message id, conversation peer (account/device/
routing/signal id + known other devices), body и sent_at. Получатель принимает
SyncFrame только если аутентифицированный sender account равен его
собственному account; чужой аккаунт не может инжектировать sync. Получатель
сохраняет исходящую копию в conversation peer; сам SyncFrame не показывается
как входящее сообщение.

Delivery/read receipts передаются как E2EE `ReceiptFrame`
(`__TESSERA_RECEIPT_V1__`) с message_id и state (`delivered`/`read`) на
sender и его active devices. Receiver принимает receipt только если
аутентифицированный sender совпадает с conversation peer, а локальное
сообщение — outgoing в этой беседе; статус монотонен (read не перезаписывается
delivered). Receipts best-effort: сервер их не хранит, повторная отправка при
refresh возможна; fan-out на другие устройства sender зависит от известного
recipient device list (DEV-021).
Attachment recipient fan-out использует отдельный file key/file id/AAD для
каждого устройства получателя; attachment self-sync помечает chunk
`sync_conversation` (принимается только от own account) и сохраняется как
исходящая копия; per-device retry повторяет все сохранённые copies (DEV-020).

### 4.2.5 Key verification

- Safety number строится через libsignal `Fingerprint` для пары identity keys
  (с учётом стабильных идентификаторов). Не реализуем SHA-хеш вручную.
- UI: 60-значный номер, QR-код, сравнение in-person; «verified» хранится
  локально.
- Смена identity key: `IdentityKeyStore.saveIdentity` возвращает признак
  замены; приложение обязано:
  1. не отправлять сообщения в старую/новую сессию автоматически;
  2. показать предупреждение с old/new fingerprint;
  3. предложить re-verify safety number или явный reset;
  4. записать событие локально (без отправки на сервер).
- Safety number не является доказательством, если пользователь не сравнил
  его по независимому каналу. UI должен объяснять это.

## 4.3 Вложения, изображения, медиа

### 4.3.1 Формат

- Клиент генерирует `file_key = CSPRNG(32)`, `file_id = CSPRNG(16)`.
- Файл разбивается на chunks по 256 KiB (последний меньше).
- Каждый chunk шифруется AES-256-GCM: `nonce = CSPRNG(12)`, `aad =
  "tessera.attachment.v1" || len(file_id) || file_id || len(owner_device) ||
  owner_device || u32(chunk_count) || u32(chunk_index)`, где `owner_device` —
  UUID устройства-получателя; `ciphertext||tag`.
- `file_key` и метаданные (имя, MIME, размер, SHA-256 plaintext, число
  chunk’ов) идут в E2EE-сообщении каждого chunk. Ключ не хранится на сервере;
  Android хранит его только в SQLCipher.
- Thumbnails/preview и AV scanning не реализованы.
- Лимит Android v1.0: **4 MiB на файл, 1 файл, 16 chunks на устройство и
  ≤60 chunk uploads на одну отправку** (relay envelope ≤1 MiB и 60 uploads/мин).
  Recipient fan-out умножает chunks; при 4 MiB и ≥4 устройствах клиент
  отказывает. Более крупные лимиты требуют отдельного протокола/пейсинга и
  security review; см. DEV-020.
- Имена файлов и MIME не передаются серверу. Размер chunk’а/количество
  являются метаданными, неизбежными для транспорта.

### 4.3.2 Доставка и восстановление

- Манифест и chunks доставляются как E2EE-сообщения/envelopes. Chunk
  envelope может быть отдельным ciphertext’ом; он не содержит plaintext.
- Получатель проверяет AAD, tag, индекс, общий размер, SHA-256; только после
  проверки собирает файл. Частично загруженные chunks хранятся в шифрованном
  кэше; после 7 суток/отмены/ошибки удаляются.
- Докачка: клиент запрашивает отсутствующие chunks по manifest id (E2EE
  control message), не повторяет всю передачу. Сервер не должен вести
  постоянный индекс вложений; chunk envelopes имеют TTL.
- Запрещено сохранять thumbnails в системный photo gallery без явного
  действия пользователя; при экспорте — предупреждение.

### 4.3.3 Медиа

- Изображения/видео/аудио рассматриваются как файлы. Если позже появится
  transcoding/стриминг, он должен происходить на устройстве; серверное
  перекодирование запрещено (сервер не должен получать plaintext).
- Метаданные (EXIF/GPS) удаляются по умолчанию при отправке изображений
  (пользователь может явно сохранить — с предупреждением). Это privacy
  feature, не криптографическая гарантия.

## 4.4 Локальное хранение и hardware wrapping

### 4.4.1 Android

- DEK: 256-bit CSPRNG, генерируется при создании локальной БД.
- KEK: Android Keystore AES-256-GCM, `setUserAuthenticationRequired(true)`
  по политике (biometric/device credential), `setIsStrongBoxBacked(true)`
  при наличии; `KeyInfo.isInsideSecureHardware()` должен быть true, иначе
  приложение не должно создавать постоянную БД/аккаунт (policy; fallback
  только с явным предупреждением и отдельным решением, DEV-003).
- Wrapped DEK (`nonce || ciphertext || tag`) хранится в SharedPreferences/
  Keystore-adjacent encrypted storage; сам DEK не пишется на диск.
- БД: SQLCipher с raw key; `PRAGMA key` задаётся полученным DEK; WAL
  журнал шифруется SQLCipher; `secure_delete=ON`; периодический
  `VACUUM`/checkpoint.
- Identity key, session records, TOTP seed (если приложение выступает
  аутентификатором), prekeys — внутри зашифрованной БД или отдельно
  hardware-wrapped. DPoP auth key — только Keystore (non-exportable).
- Backup: `android:allowBackup="false"`, `dataExtractionRules`/`fullBackupContent`
  исключают БД/Keychain-подобные данные; no auto backup. Проверяется тестом.

### 4.4.2 iOS

- DEK: 256-bit CSPRNG.
- KEK: P-256 key agreement key в Secure Enclave (`SecureEnclave.P256.
  KeyAgreement`), доступ через Keychain с `kSecAttrAccessibleWhenUnlockedThis
  DeviceOnly` и access control (biometric/passcode). Wrap: ephemeral P-256 →
  ECDH → HKDF-SHA256 → AES-256-GCM (CryptoKit). SE key non-exportable.
- Wrapped DEK и metadata — Keychain/Data Protection; SQLCipher DB — в
  app-private container с `NSFileProtectionCompleteUntilFirstUserAuthentication`
  или `Complete` (по политике; Complete может ломать background work —
  задокументировать).
- Backup: DB/файлы исключены из iCloud Backup (`isExcludedFromBackup`),
  Keychain items — `ThisDeviceOnly`; отключить iCloud backup данных
  приложения. Проверять на устройстве.
- Secure Enclave не генерирует X25519 — identity/session keys защищены
  wrapping-ключом SE, а не non-exportable X25519. Это `DEV-003`.

### 4.4.3 TOTP seed и passkeys

- Passkey private keys находятся в platform authenticator/security key;
  приложение получает только public credential и подписывает assertion через
  WebAuthn API. Сервер хранит public key, credential id, sign count, UV flag.
- TOTP seed: генерируется на устройстве (160-bit random), показывается в
  виде QR/секрета; хранится hardware-wrapped; на сервере — только KMS-
  encrypted. Пользователь может использовать внешний authenticator; seed
  не синхронизируется сервером.
- Recovery codes: 10×128-bit, генерируются на устройстве, показываются один
  раз; на сервер уходят только Argon2id-хеши. После подтверждения plaintext
  удаляется из UI/памяти. Если пользователь потерял коды — перегенерация
  требует step-up и инвалидирует старые.

## 4.5 Ключи сервера и KMS

### 4.5.1 Иерархия

```text
Cloud KMS/HSM
 ├── auth-signing (ES256, access tokens)             per env/region
 ├── auth-encryption (AES-256 data keys)             TOTP secrets, phone, push tokens
 ├── auth-index-hmac (HMAC-SHA256)                   phone lookup (rotatable)
 ├── audit-integrity (HMAC/SHA-256 hash chain)       append-only
 └── TLS/edge certs                                  managed ACME/CA
```

- Каждый ключ имеет purpose, environment, region, owner, rotation policy,
  access policy. Ключи разных env не используются совместно.
- Envelope encryption: KMS `GenerateDataKey` → plaintext data key (только
  память, zeroize) → AES-256-GCM encrypt field → store ciphertext + wrapped
  key + key id/version. Decrypt требует KMS.
- HMAC lookup: phone normalized E.164 → HMAC-SHA256; HMAC key в KMS.
  Ротация HMAC требует reindex (dual-read window) и отдельного runbook.
- JWT signing: private key в KMS, подпись через KMS Sign; public JWKS
  публикуется; kid/rotation. Сервер не хранит приватный ключ.
- TLS private keys: edge/ACME; не в git. Pinning keys — offline backup.
- Сервер не имеет ключей сообщений/identity keys; это не KMS-объекты.

### 4.5.2 Ротация

| Ключ | Период | Порядок |
|---|---|---|
| TLS cert | 60–90 дней | ACME; pin backup; мониторинг CT |
| Access JWT signing | 90 дней | publish new JWKS → sign new tokens → retire old |
| Auth encryption data keys | per-record; CMK yearly | KMS manage; rewrap optional |
| HMAC phone index | 180 дней | dual-read, reindex, revoke old |
| TOTP seed | при enrollment | re-enroll by user |
| Signal prekeys | OTK replenished; signed prekey 7–14 дней | libsignal rotation; server returns new bundle |
| DPoP key | per install/session | re-register device; old auth revoke |
| Recovery codes | per generation | step-up, single-use |

### 4.5.3 Zeroization

- Secret buffers очищаются после использования (best effort на managed
  runtime; на iOS/Android использовать платформенные API/`zeroize` где
  доступно).
- Не логировать объекты ключей, не сериализовать их в crash dumps.
- При удалении аккаунта/выходе: удалить wrapped DEK, SQLCipher DB, keychain/
  keystore aliases, TOTP seed, recovery code UI, notification payloads,
  thumbnails/cache. Затем crypto-erase: удаление KEK/DEK делает данные
  нечитаемыми. Для flash-носителей физическое затирание не гарантируется —
  см. retention.

## 4.6 Транспорт

- TLS 1.3 mandatory. TLS 1.2/1.1/1.0, HTTP, cleartext WebSocket запрещены.
- Cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256,
  TLS_AES_128_GCM_SHA256 (по политике); X25519 (и PQ hybrid при поддержке
  платформы/сервера), P-256.
- HSTS: `max-age=31536000; includeSubDomains; preload` (preload после
  стабилизации). API не слушает 80; нет fallback.
- Certificate pinning: SPKI SHA-256, минимум 2 pins (active + offline backup)
  в release. Pins обновляются только с релизом приложения; remote update
  запрещён (или подписан и не может ослабить). Pinning failure — hard fail,
  без «продолжить всё равно». Backup pin хранится в offline HSM/секретном
  хранилище и не используется в продакшене до ротации.
- Certificate Transparency: мониторинг issuance; CAA; DNSSEC; HSTS.
- mTLS внутри; сертификаты ≤24h, автоматическая ротация. NetworkPolicy
  deny-all; egress allowlist.
- WebSocket: только wss, тот же TLS/pinning, короткоживущий ticket,
  привязанный к DPoP/device; сообщения — ciphertext; heartbeat; no message
  persistence after delivery.

## 4.7 Аутентификация и привязка токенов

### 4.7.1 Passkey + TOTP

- Регистрация/логин: WebAuthn Relying Party ID = production API domain,
  origin = app-associated domain; challenge ≥128-bit, TTL 5 минут, one-time.
- `userVerification=required`, `residentKey=required`/discoverable,
  `attestation=direct`? Для privacy лучше `none`; attestation passkey не
  обязательна, device attestation отдельно. Решение: attestation `none` для
  passkey, Play Integrity/App Attest для приложения.
- После passkey assertion обязателен TOTP (кроме enrollment/восстановления,
  где порядок определён). TOTP verification:
  - time-step 30s, window ±1, single-use: сервер хранит последний
    использованный step для аккаунта; step ≤ last_step отклоняется;
  - 6 digits, HMAC-SHA1 (RFC 6238); secret 160-bit;
  - attempts ≤5 за 5 минут, backoff; при исчерпании — блокировка TOTP на
    время, passkey остаётся, support runbook;
  - секрет в KMS-envelope encryption; не логируется.
- Passkey: сохранить `credentialId`, `publicKey`, `signCount`, `transports`,
  `aaguid`, `uv`; sign count increase проверяется; backup eligibility flags
  учитываются. Если credential backup-able (multi-device passkey), допустимо;
  это повышает доступность, но не отменяет TOTP.

### 4.7.2 Session/DPoP

- DPoP (RFC 9449): клиент генерирует P-256 keypair в hardware; при login
  публикует публичную часть. Access JWT: `cnf.jkt = thumbprint(DPoP pub)`;
  срок 2 минуты. Каждый API-запрос и refresh включает DPoP proof с
  `htm`, `htu`, `iat`, `nonce` (server nonce); сервер проверяет подпись,
  thumbprint, nonce, ≤30s, jti replay.
- Refresh: 256-bit random; в БД только SHA-256 hash, family id, device id,
  expiry 30 дней, used flag. Rotation при каждом refresh. Повторное
  использование → revoke family + alert. Refresh привязан к device и DPoP
  thumbprint.
- Access token нельзя обновить без DPoP; украденный bearer не даст
  обновить. При revoke auth проверяет статус device на каждом запросе, relay
  — через device-status introspection с 5-секундным cache (fail-closed при
  недоступности auth); остаточное окно ≤5с. Binding к device для
  чувствительных маршрутов проверяется дополнительно.
- Logout: revoke refresh; access TTL естественный. Revoke all devices:
  revoke families + sessions; push tokens; prekeys; device-status
  introspection отклоняет access JWT. 
- Session list: device name/platform/last seen/created; no IP. Пользователь
  может отозвать. Новое устройство не получает доступ к старым envelope.

### 4.7.3 Step-up

- Challenge для WebAuthn (UV) + TOTP; step-up token 5 минут, JWT ES256 с
  `aud=step_up:<action>`, `sub`, `device`, `jti`, `exp`; one-time хранится в
  БД/Redis. Требуется DPoP binding.
- Для удаления аккаунта/отзыва всех устройств/смены recovery codes — step-up.
- Нельзя получить step-up только по access token; обязательны оба фактора.
- TOTP replay window и device attestation при step-up.

### 4.7.4 Recovery

- 10 single-use recovery codes; Argon2id hashes; коды не хранятся в plaintext.
- Реализован аварийный сценарий «потеряны оба фактора»:
  - 2 unused recovery codes + phone → recovery request с 72h `not_before`;
  - SMS-предупреждение и trusted device могут отменить запрос до claim;
  - после 72h claim отзывает устройства/refresh, удаляет passkey/TOTP/recovery
    codes/prekeys/push, drains relay и сбрасывает account в `pending`;
  - затем обычный registration flow enroll'ит новые passkey/TOTP/recovery/device.
- При регистрации клиент отправляет только Argon2id hashes; при recovery один
  или два plaintext-кода передаются по TLS и проверяются против хэшей, не
  логируются и не сохраняются. Это осознанное исключение из «plaintext кодов нет
  на сервере даже в момент recovery».
- Потерян только passkey: TOTP code + один recovery code → короткоживущий
  recovery ticket; обычный WebAuthn registration enroll'ит replacement passkey,
  старые passkeys удаляются при успешном complete.
- Потерян только TOTP: passkey assertion ticket + один recovery code → recovery
  ticket; обычные totp enroll/confirm заменяют TOTP. Recovery ticket одноразовый
  и consume'ится только после подтверждения.
- SMS fallback реализован для lost-TOTP и lost-passkey recovery. Lost-TOTP:
  passkey login ticket + зарегистрированный phone + SMS-код → recovery ticket
  для замены TOTP. Lost-passkey: текущий TOTP проверяется первым, затем SMS-код
  → recovery ticket для replacement passkey enrollment. Это не обычный login:
  SMS-код не заменяет оба фактора и не логинит сам по себе. Каждое
  использование/отмена/claim — audit-событие без кодов и claim secret; никогда
  не отправлять SMS с содержимым. Предупреждение о SIM-swap риске показывается в
  app; см. C-06/DEV-019.
- Account recovery при утрате всего — вне v1.0? План: support по
  recovery-кодам; если кодов нет — аккаунт невосстановим, создаётся новый.
  Это нужно явно сообщить пользователю при регистрации. См. threat model.

## 4.8 Post-compromise security и forward secrecy

- PFS: Double Ratchet message keys удаляются; локальные ключи шифруются;
  при lock/фоновом режиме — минимизация памяти.
- PCS: DH ratchet после компрометации; PQ ratchet (если активен) повышает
  устойчивость к harvest-now. Компрометация устройства раскрывает текущую
  сессию/историю на устройстве, но не другие устройства.
- Identity key compromise: злоумышленник может имперсонировать устройство;
  key-change warning у контактов; отзыв устройства/перерегистрация.
- Компрометация сервера: не даёт ключей; может подменить prekeys (safety
  number), удалить/задержать envelopes, раскрыть метаданные. Key
  transparency отсутствует (`DEV-006`).

## 4.9 Группы (MLS) — v1.1 design, не v1.0

- Протокол: MLS RFC 9420, ciphersuite с X25519/AES-128-GCM/SHA-256/Ed25519
  (или более сильная при поддержке обеих платформ); реализация OpenMLS или
  mls-rs, не самописная. PQ hybrid — отдельное решение после аудита.
- Групповое состояние, дерево ключей, epoch keys — только на устройствах.
- Сервер доставляет MLS handshake/application messages как opaque envelopes
  per recipient device; не хранит групповую историю, не делает commit
  processing, не знает состав группы (только routing).
- Membership changes: Add/Remove/Commit через MLS; forward secrecy и PCS в
  рамках MLS. Каждое устройство — отдельный leaf; удаление устройства —
  Remove. Новое устройство — Add, пустая история (group state не включает
  старые application messages; можно получить только новые).
- UI: предупреждения о membership changes; safety number/key verification;
  group id/epoch. Сервер не имеет ключей.
- Требуется: отдельный threat model, тестовые векторы MLS, аудит
  реализации, UX. В v1.0 группы отсутствуют (`DEV-001`).

## 4.10 Тестирование криптографии и верификация

Обязательные проверки:

1. **Upstream conformance.** Запускать тестовые векторы libsignal для
   закреплённой версии (PQXDH/Double Ratchet/prekey messages). Не
   подменять их собственными «векторами».
2. **E2E property tests.** Два/три устройства, multi-device fan-out, out-of-
   order, duplicates, lost messages, key change, skipped keys limit, session
   reset. Property: сервер не может расшифровать; AEAD tamper reject.
3. **Attachment tests.** Chunk boundaries (0, 1, 256K, 256K+1, max), nonce
   uniqueness, AAD binding, truncated/reordered chunks, hash mismatch.
4. **Local DB.** SQLCipher key not in plaintext/logs; backup exclusion;
   crypto-erase; expired rows absent after cold start and background.
5. **Transport.** Packet capture: no plaintext strings; TLS 1.3 only; pinning
   failure rejects; HSTS; no HTTP.
6. **Server cannot decrypt.** Job/test with server DB/KMS access cannot
   recover plaintext; E2EE key material exists only on devices.
7. **Key substitution.** MITM/proxy substitutes prekey → client detects key
   change/safety number mismatch, blocks auto-send.
8. **Fuzzing.** Parsers of JSON/CBOR envelopes, manifests, WebAuthn, JWT;
   `cargo-fuzz`/libFuzzer/AFL for Rust/C; OSS-Fuzz for deps where possible.
9. **Crypto review.** Independent review of integration: IV/nonce handling,
   AAD, key storage, RNG, downgrade, libsignal config, PQ activation, memory
   zeroization, logs. Findings tracked with severity/deadline.
10. **SBOM + dependency diff.** Reproducible build check; compare binary/SBOM
    with CI; verify signatures.

## 4.11 Явные криптографические компромиссы

| ID | Компромисс | Причина | Mitigation | Срок |
|---|---|---|---|---|
| C-01 | X25519 identity/session keys не non-exportable на iOS/Android | SE/StrongBox не поддерживают X25519; libsignal использует Curve25519 | Hardware wrapping DEK/KEK, lock, no backup, memory minimization; отдельный DPoP P-256 non-exportable | пересмотр 2027-12-31; см. DEV-003 |
| C-02 | Нет key transparency | Сложность/зрелость; v1.0 | Safety numbers, key-change warning, out-of-band verification | v1.1 investigation; DEV-006 |
| C-03 | Нет sealed sender | Изменения протокола/инфраструктуры | Sender address в client frame v1 внутри opaque ciphertext поля; relay не парсит/не логирует/не хранит; получатель аутентифицирует account/device/routing+identity по directory; будущий sealed sender | v1.2; DEV-008 |
| C-04 | PQ ratchet/активация зависит от сборки libsignal | Проверить | Обязательный PQXDH, запрет downgrade; тест | до GA |
| C-05 | Recovery с 72h delay снижает строгость new-device approval | Доступность при утрате факторов | Уведомления, отмена, audit, 2 recovery codes; не обычный flow | постоянно, review |
| C-06 | SMS fallback | Восстановление доступа | Lost-TOTP (passkey ticket + phone) и lost-passkey (TOTP first + phone); только recovery ticket, не login; предупреждение/SIM-swap residual | review 2027-06-30 |
| C-07 | Группы отсутствуют | Нельзя имитировать MLS | Отдельный v1.1 с MLS | 2027-06-30; DEV-001 |
| C-08 | Contact discovery отсутствует | Нельзя выдавать keyed-hash за PSI | Ручное добавление; OPRF+MPC design | 2027-03-31; DEV-002 |

Все компромиссы должны быть формально приняты владельцем продукта и
безопасности до GA; иначе компонент не выпускается.
