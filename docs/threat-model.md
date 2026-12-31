# 3. Threat model и Privacy Impact Assessment

Дата: 2026-12-29. Методология: STRIDE + LINDDUN-подобный анализ приватности,
привязка к архитектуре v1.0. Документ должен пересматриваться при каждом
изменении протокола, auth-потоков, push, contact discovery и состава
провайдеров.

## 3.1 Активы

| Актив | Ценность | Где находится |
|---|---|---|
| Plaintext сообщений/вложений | критическая | только RAM устройства пользователя |
| Приватные identity/session keys | критическая | устройство, hardware-wrapped |
| Локальная история и метаданные чатов | высокая | SQLCipher на устройстве, 7 суток |
| Публичные prekeys/identity keys | средняя (целостность критична) | Accounts DB |
| Auth-факторы: passkey private key, TOTP secret, recovery codes | критическая | authenticator/устройство; сервер хранит только публичные/зашифрованные/хешированные формы |
| DPoP private key | высокая | Keystore/SE |
| Секреты KMS/HSM, signing keys | критическая | KMS/HSM |
| Envelopes | средняя (конфиденциальность обеспечивается E2EE) | Relay DB, ≤7 суток |
| Метаданные: routing id, размер, время, IP | средняя | Relay DB/edge/logs |
| Телефон и push token | высокая (PII) | Accounts DB, зашифрованы |
| Audit-логи | средняя | audit storage |
| Код и релизный pipeline | критическая (supply chain) | Git, CI, артефакты |

## 3.2 Модель нарушителя

| ID | Нарушитель | Возможности | Цель |
|---|---|---|---|
| A1 | Пассивный сетевой наблюдатель | видит трафик, DNS, SNI, IP, размеры/тайминг | метаданные, контент |
| A2 | Активный MITM / подменная сеть | перехват, инъекция, подмена сертификата/DNS | расшифровка, инъекция сообщений |
| A3 | Скомпрометированный сервер/облако | доступ к БД, памяти сервисов, KMS-политикам (не HSM-ключам) | содержимое, mass surveillance, social graph |
| A4 | Инсайдер-администратор | доступ к инфраструктуре, логам, конфигурации | данные, саботаж |
| A5 | Скомпрометированное устройство | malware, root/jailbreak, физический доступ | ключи, история, сессии |
| A6 | Кража/потеря устройства | доступ к locked/unlocked устройству | история, аккаунт |
| A7 | Push/SMS провайдер | доставка, метаданные, payload | контент, связь отправитель↔получатель |
| A8 | Malicious contact / социальная инженерия | отправка ссылок/файлов, фишинг | устройство, аккаунт |
| A9 | Злоупотребление API | spam, enumeration, credential stuffing, DDoS | аккаунты, доступность |
| A10 | Legal/государственное принуждение | запросы к серверу и провайдерам | данные, метаданные |
| A11 | Supply-chain атакующий | зависимость, CI, подпись, обновление | backdoor, ключи |
| A12 | Злоумышленник с квантовым компьютером (будущее) | harvest now, decrypt later | долгосрочная конфиденциальность |

## 3.3 Предположения и границы

- SE/TEE/StrongBox и платформенный CSPRNG не скомпрометированы. Если
  аппаратный корень доверия скомпрометирован, гарантии E2EE на этом устройстве
  теряются; это вне модели.
- TLS 1.3 и pinning корректно реализованы; пользователь не игнорирует
  предупреждения.
- libsignal, TLS, WebAuthn, Argon2, SQLCipher, AES-GCM — проверенные
  реализации; уязвимость в них — новая угроза, требующая обновления/SBOM.
- Сервер не хранит историю. Он не может расшифровать messages, даже имея все
  БД, кроме auth-секретов.
- Device attestation не является доказательством безопасности устройства;
  это сигнал риска.
- Root/jailbreak не защищается полностью: устройство под контролем атакующего
  может иметь доступ к расшифрованным данным в RAM при разблокированном
  приложении.

## 3.4 STRIDE по компонентам

### 3.4.1 API Gateway / Edge

| Угроза | Сценарий | Меры | Residual |
|---|---|---|---|
| S | Подмена TLS/MITM | TLS 1.3, pinning, HSTS, no HTTP | Компрометация CA/устройства; pinning снижает |
| T | Модификация запросов | TLS, подпись DPoP, server-side validation | Компрометация edge-провайдера |
| R | Отказ от авторства | DPoP-bound access tokens, server audit | Сессии могут быть украдены с unlock-устройства |
| I | Утечка ciphertext/метаданных через logs | Запрет body/query logging, redaction | Утечка IP/размера |
| D | DDoS/rate exhaustion | WAF, provider DDoS, quotas | Провайдер edge |
| E | Эскалация доступа | JWT verification, mTLS, least privilege | Ошибка конфигурации |

### 3.4.2 Auth Service

| Угроза | Сценарий | Меры | Residual |
|---|---|---|---|
| S | Фишинг passkey | WebAuthn origin binding, RP ID, UV | Пользователь добровольно вводит код на фишинговом сайте? WebAuthn не отдаст ключ; recovery-code фишинг возможен |
| S | SMS fallback перехват | SMS не даёт обойти passkey+TOTP; rate limit; риск-сигналы; предупреждение | SS7/SIM swap для регистрации/recovery |
| S | Abuse account recovery (2 кода + phone) | 2-of-10 кодов, 72h `not_before`, SMS warning, trusted-device cancel, rate limits, audit; до claim факторы не меняются | Фишинг/кража кодов, отказ SMS/UI; residual DEV-019 |
| T | Подмена TOTP кода/секрета | TLS; KMS encryption at rest; replay protection | Компрометация KMS/HSM |
| S | Abuse per-factor recovery | lost passkey требует TOTP+recovery code; lost TOTP требует passkey assertion+recovery code; recovery ticket одноразовый; old passkeys заменяются | Кража TOTP+кода или passkey+кода; lost-TOTP без SMS; residual DEV-019 |
| T | Подмена device key при approval | approval подписывает hash конкретной identity key; сравнение short-code; server не может изменить без detection | Злой инсайдер/сервер может подменить ключ, safety numbers detect; no KT |
| R | Rainbow/credential stuffing | Argon2id для recovery, rate limit, breached-password не применимо; passkey/TOTP | Phished recovery code |
| I | Account enumeration | Униформенные ответы, задержки, discovery rate limits, SMS after verify | Timing/edge side channels |
| D | Доступность SMS/TOTP brute force | Attempts, lockout, exponential backoff, provider limits | DoS на конкретный аккаунт |
| E | Step-up bypass | action/audience-bound one-time step-up token, DPoP binding, TOTP+UV | Кража разблокированного устройства |

Дополнительно: **passkey discoverable** позволяет входить без ввода
идентификатора, что снижает enumeration. Если authenticator не поддерживает
discoverable credentials, пользователь не может войти; это продуктовое
ограничение. Fallback с вводом телефона не должен раскрывать наличие
аккаунта.

### 3.4.3 Relay Service / envelopes

| Угроза | Сценарий | Меры | Residual |
|---|---|---|---|
| S | Подмена ciphertext | E2EE (AEAD/ratchet) обнаруживает; TLS | Сервер может удалить/задержать, но не прочитать |
| T | Замена/переупорядочивание | Ratchet message keys, AEAD, message id, replay windows | DoS drop |
| R | Отправка от чужого имени | Auth+DPoP на upload; sender address в opaque client frame, получатель сверяет его и libsignal identity по `/v1/devices/{id}/identity`; safety numbers; forged/mismatched frame не ack | Скомпрометированный device; скомпрометированный key directory |
| I | Сервер читает контент | Нет ключей; ciphertext only | Анализ размеров/тайминга |
| I | Social graph | sender не хранится в БД/metadata; sender address в opaque client frame (relay не парсит/не логирует); routing id opaque; rate limits; sealed sender — future | IP + recipient routing id transient; relay технически может разобрать sender frame; server может correlate |
| I | Backup/PITR утекает envelopes | backup/PITR disabled, отдельный кластер, retention policy | Ошибка конфигурации; аудит IaC |
| D | Переполнение очереди | квоты, TTL, rate limit, backpressure, max size | DoS от легитимного отправителя |
| E | Доступ к чужой очереди | DPoP-bound session + routing id; ownership check; ack owner | Кража токена |

**Явно:** relay — транспортный буфер, не история. Envelope не содержит
sender, subject, file name; сервер не индексирует ciphertext. Операционный
индекс по `(recipient_routing_id, expires_at)` нужен для выдачи/удаления и не
является поиском по содержимому. Это документированный компромисс (DEV-007,
DEV-008).

### 3.4.4 Push / SMS

| Угроза | Сценарий | Меры | Residual |
|---|---|---|---|
| I | Push provider читает контент | generic payload, data-only/alert без текста; no sender; no attachment | Метаданные: факт получения, timing, token |
| I | Push token leak | store encrypted (KMS), access only push service, rotate on reinstall | Провайдер/ОС |
| S | Подмена push | TLS к FCM/APNs, provider auth; приложение перепроверяет pull через сервер | Push не является доверенным каналом данных |
| D | Push throttling | pull/WS fallback; no delivery guarantee | Задержка уведомлений |
| I | SMS content | только OTP, no message content; warn user | SMS provider/SS7 |

### 3.4.5 Mobile client

| Угроза | Сценарий | Меры | Residual |
|---|---|---|---|
| I | Plaintext на диске | SQLCipher, hardware-wrapped DEK, no backup, no logs | Root/jailbreak, forensic recovery |
| I | Ключи в памяти | hardware wrapping, lock on background, minimize lifetime | Memory dump на compromised device |
| T | Подмена приложения/обновления | signed builds, Play App Signing/Apple signing, attestation, pinning | Компрометация signing key/CA |
| T | MITM | pinning + TLS 1.3 | Компрометация двух pins |
| S | Кража identity key | hardware-wrapped, no export, re-registration on new device | Rooted device |
| R | Подмена safety number | manual verification, key-change warning, no silent TOFU | Пользователь игнорирует предупреждение |
| I | Screenshot/recents | FLAG_SECURE / iOS screen-capture blur policy; disable in app switcher | Пользовательский screenshot, внешняя камера |
| E | Обход lock | OS biometrics/passcode; app-level lock policy | OS compromise |
| D | DoS/батарея | retry/backoff, WorkManager constraints, batch, no tight WS loop | Malicious server push spam; rate limit on server |

### 3.4.6 Contact discovery (v1.1 design; v1.0 disabled)

| Угроза | Сценарий | Меры |
|---|---|---|
| I | Утечка адресной книги на сервер | OPRF + Bloom filter, no raw numbers, no contact graph storage |
| I | Enumeration | auth + attestation + rate limit + per-account quotas; Bloom false positives; no directory dumps |
| I | Совпадения раскрывают социальный граф | Server doesn't see matches; client only learns own contacts; no logging of input |
| T | Malicious directory | signed filter/epoch, TLS |
| D | Дорогой query | batch limits, client-side batching |

В v1.0 endpoint отсутствует. Ручной ввод одного номера — отдельное действие;
он всё равно раскрывает серверу этот номер. Это residual metadata, см.
DEV-002.

### 3.4.7 Admin/audit/KMS

| Угроза | Сценарий | Меры |
|---|---|---|
| E | Инсайдер читает messages | Нет ключей/plaintext; relay access segregation; support not allowed |
| I | KMS key exfiltration | HSM, least privilege, separation of duties, audit, rotation |
| T | Подмена audit | append-only, hash chain, retention lock |
| R | Repudiation | audit with actor, timestamps, request id, no content |
| D | Потеря KMS | Multi-AZ, backup, recovery runbook (accounts only) |

## 3.5 Угрозы верхнего уровня

### T-01. MITM
TLS 1.3 + certificate pinning (2 SPKI pins: current+backup), HSTS, no HTTP,
certificate transparency monitoring. Pinning failure = fail closed. E2EE
additionally protects content even if TLS is terminated by a corporate proxy
that the user explicitly trusts; pinning prevents silent proxy. MITM cannot
forge safety numbers without key substitution; key change warning.
**Residual:** compromised endpoint/CA/OS; user bypasses warnings.

### T-02. Компрометация сервера
Attacker gets Accounts DB, relay DB, logs, KMS policies (not HSM plaintext).
Can read metadata, phone ciphertext? Phone encrypted with KMS; if KMS access
also stolen, phone numbers, push tokens, TOTP secrets (encrypted), passkey public
keys, prekeys. Cannot decrypt messages. Can DoS, substitute keys if also
controls API responses. Safety numbers detect substitution; TOFU remains.
**Response:** revoke sessions/device keys, key rotation, notification, forensic
image, incident plan. Server rebuild from IaC; no history restoration needed.
**Residual:** metadata leakage; first-contact key substitution.

### T-03. Компрометация устройства
Malware/root can read decrypted messages while app is unlocked, steal DPoP
tokens, keys from RAM, screenshots. Hardware wrapping helps at rest, not at
runtime. Mitigations: attestation signal, root/jailbreak policy, lock on
background, short token TTL, step-up, no plaintext backups, remote revoke.
**Residual:** device compromise is a loss for that device's local history and
future messages on that device. It does not expose other devices' history.

### T-04. Replay и duplicate
- Envelope replay: same id idempotency; recipient device auth; app-level message
  id dedupe; libsignal message keys ratchet, replay rejected.
- Duplicate delivery: ack may be lost; client dedupes; decrypt failure/duplicate
  message keys.
- Out-of-order: Double Ratchet skipped-message keys with limit; app queue orders
  by protocol timestamp; attachment chunks carry indices and AEAD AAD.
- Server-side replay: nonce for DPoP/step-up, refresh rotation, TOTP time-step
  monotonic, WebAuthn challenge one-time TTL.
**Residual:** memory exhaustion from skipped messages bounded by protocol
limits; malicious sender could send many messages (rate limit).

### T-05. Metadata leakage
Server necessarily sees IP, time, size, recipient device routing id, and
transient sender account. It does not store sender in envelope. It may infer
traffic volumes and active hours. Push provider sees device token and wake
pattern. Edge/WAF may retain IP. Contact discovery v1.1 designed to avoid raw
contacts. **Sealed sender not in v1.0.**
Mitigations: traffic padding? Not in v1.0; batching? No; TLS length
leakage inherent; generic push; minimal logs; no analytics. Residual high for
traffic-analysis; documented DEV-008.
**Legal requests:** server can disclose only account metadata, public keys,
push tokens, auth metadata, audit, and ciphertext envelopes if not yet expired.
No plaintext, no decryption capability. Minimize with legal review and
transparency report where lawful. Never create new data for request.

### T-06. Push provider
FCM/APNs sees generic signal and device token. No content/sender. Timing
reveals that recipient got an event. Provider compromise/abuse can suppress.
Client treats push as hint only, always pulls/decrypts. No push token in logs.
**Residual:** push provider metadata; device token linkage. Rotate on reinstall;
do not use advertising IDs.

### T-07. Contact discovery
v1.0: none, manual add. v1.1 proposal uses OPRF + signed Bloom filter, no raw
upload/no graph. Still leaks query count/timing and can enable enumeration
within rate limits. Attestation and quotas mitigate. No analytics use.
**Residual:** metadata, false positives, denial of service. Needs privacy review
before enablement.

### T-08. Abuse / spam / fraud
Phone+SMS onboarding, device attestation, rate limits, per-account quotas,
reputation (no message content), block/report with local evidence. Reports should
not automatically upload content; user can choose to attach E2EE? Report
abuse requires content visibility, conflicts with E2EE. Product decision:
local block is implemented (blocked sender envelopes are dropped and acked
before decryption); a user-initiated support-email report link exists but does
not attach content automatically; server-side report intake/moderation remains
absent; server sees only envelope volume. This is a documented trade-off
(DEV-010).
**Residual:** spam at scale via many accounts/SMS; costs, provider limits.

### T-09. Legal requests
No message history. Provide minimal metadata and ciphertext only under valid
process. Key escrow absent. Notify user unless prohibited. Legal hold cannot
create plaintext; envelope TTL policy and deletion must be preserved except
where law requires preservation, which would be an explicit written exception
approved by counsel. This exception must be documented per request. No
backdoors/weak crypto. Transparency report. 
**Residual:** metadata disclosure; compelled SMS provider data.

### T-10. Quantum / harvest-now-decrypt-later
TLS 1.3 today; libsignal session: PQXDH (Kyber) if available in the pinned
libsignal version, which provides post-quantum initial key agreement; double
ratchet with classical DH for ongoing. "Harvest now" of envelopes is mitigated
for session establishment only to the extent PQXDH is used; long-term identity
keys and DH ratchet remain quantum-vulnerable. Need confirm libsignal build and
plan migration to post-quantum ratchet. Documented in crypto spec.
**Residual:** long-term E2EE PQ migration; require crypto review.

### T-11. Supply chain
Pinned dependencies, lockfiles, SBOM, SLSA provenance, signed artifacts,
reproducible builds, no mutable tags, least-privilege CI OIDC, protected
branches, 2-person review, dependency scanning. Compromise of build signing
key is critical. KMS/HSM-backed signing, separation, revocation plan.
**Residual:** maintainer/OS compromise.

### T-12. Account takeover / credential stuffing
Passkey phishing resistance + TOTP; rate limits; attestation; no passwords;
SMS fallback restricted; recovery codes hashed; session/device binding. New
device approval. **Residual:** phishing of TOTP/recovery codes, SIM swap,
malware on trusted device.

### T-13. Malicious/compromised server key substitution
Server can serve attacker-controlled prekeys. Safety numbers detect; first
contact TOFU; key-change warning. No key transparency in v1.0. **Residual:**
first-contact MITM. Compensating: out-of-band verification; future KT.

## 3.6 Privacy Impact Assessment (PIA)

### 3.6.1 Данные и цели

| Категория | Пример | Цель | Правовое основание (пример) | Retention |
|---|---|---|---|---|
| Идентификатор | телефон E.164, account id | аутентификация, маршрутизация | договор | пока аккаунт активен |
| Auth | passkey public key, TOTP secret enc, recovery hashes, DPoP pub | безопасность аккаунта | договор/legitimate interest | аккаунт; audit отдельно |
| Устройства | device name, platform, routing id, keys, push token enc | multi-device, доставка | договор | до отзыва/удаления |
| Envelopes | ciphertext, size, recipient routing id, timestamps | временная доставка | договор | ≤7 суток или ack |
| Метаданные соединений | IP, TLS, user-agent? | anti-abuse, безопасность | legitimate interest | 7–14 суток, минимизация |
| Audit | auth events, admin actions | безопасность/аудит | legal obligation/legitimate interest | 365 суток (policy) |
| Crash/telemetry | stack, version, model | стабильность | consent (crash), legitimate interest (aggregate) | 30–90 суток; опция |
| Контакты | **не собираются в v1.0** | — | — | — |

Не собираем: рекламные ID, геолокацию, содержимое переписки, имена
контактов, адресную книгу, социальный граф, биометрические шаблоны.

### 3.6.2 Принципы

- **Data minimization:** сервер не получает plaintext; sender не в server
  metadata envelope (client frame v1 внутри opaque поля несёт sender address);
  нет social graph; нет raw contacts.
- **Purpose limitation:** metadata только для доставки/безопасности; не для
  рекламы/аналитики/профилирования.
- **Storage limitation:** envelopes ≤7d; локальная история 7d; логи 14d;
  audit 365d; удаление документировано.
- **Integrity/confidentiality:** E2EE, TLS, hardware keys, KMS, least privilege.
- **Accountability:** audit, deletion evidence, DPIA review, incident response.
- **User rights:** доступ к локальной истории (на устройстве), удаление
  аккаунта, отзыв согласий, управление уведомлениями, экспорт (если появится),
  понятные privacy labels. Сервер не может предоставить историю, т.к. её нет;
  это объясняется в UI и политике.

### 3.6.3 Privacy risks

| Риск | Вероятность | Влияние | Меры | Остаточный |
|---|---|---|---|---|
| Server/cloud compromise reveals metadata | средняя | среднее | минимизация, шифрование, разделение плоскостей, аудит | средний |
| Push/SMS provider metadata | высокая | среднее | generic push, no content, contracts, regional providers | средний |
| Traffic analysis | высокая | среднее | generic data, TLS, no analytics; padding не в v1.0 | средний/высокий |
| Account enumeration | средняя | среднее | uniform responses, rate limit | низкий/средний |
| Contact discovery leakage | низкая (v1.0 off) | высокое (v1.1) | OPRF/Bloom, no raw, privacy review; disabled v1.0 | контролируется |
| Device theft | средняя | высокое | hardware-wrapped keys, lock, remote revoke, no backup | средний |
| Insider access | низкая | высокое | least privilege, audit, no message keys | средний |
| Legal overreach | средняя | среднее | no history, minimal data, legal review, transparency | средний |
| Analytics/crash leak | средняя | высокое | opt-in, scrub, no third-party ad SDK | низкий |
| Root/jailbreak | средняя | высокое | attestation warning, policy, no guarantees | высокий |

### 3.6.4 Специальные категории

Биометрия используется только локально (разблокировка/UV) и не передаётся.
Медицинские, политические, религиозные данные могут быть в сообщениях, но
сервер их не видит. Это усиливает требование E2EE и запрета аналитики.
Несовершеннолетние: продукт 18+ или parental consent по рынкам; возрастная
политика — на этапе launch.

### 3.6.5 Трансграничная передача и провайдеры

Требуется договорная и техническая оценка до выбора регионов. Account plane
может иметь data residency; relay envelopes — нет. Push-провайдеры могут
обрабатывать данные вне региона. Privacy policy должна перечислять
провайдеров и цели. Если residency обязательна — отдельные регионы/провайдеры.

### 3.6.6 DPIA conclusion

Остаточные риски приемлемы для запуска только после: независимого privacy
review, проверки контрактов с SMS/push, pen-test, проверки отсутствия PII в
логах/crash, утверждения retention и legal-процедур. Условия и владельцы —
в rollout plan.

## 3.7 Матрица «требование → угроза → контроль → тест»

| Требование | Угрозы | Контроль | Тест/доказательство |
|---|---|---|---|
| Сервер не читает messages | A1,A2,A3,A4 | E2EE, no server keys | packet capture, decrypt-fail test, schema review |
| Нет истории | A3,A10 | envelopes only, TTL, no backups | TTL tests, backup config audit |
| PFS/PCS | A5,A12 | Double Ratchet, key erasure | libsignal vectors, ratchet test |
| Key change detection | A2,A3 | safety numbers, warnings | e2e key-change test |
| Auth 2FA | A8,A9 | passkey+TOTP, step-up | auth integration/e2e |
| New device approval | A8 | trusted device approval | e2e |
| Brute force | A9 | rate limits, lockout | load/security tests |
| Transport | A1,A2 | TLS1.3, pinning, HSTS | MITM/proxy test, config audit |
| Push privacy | A7 | generic payload | payload capture |
| Contacts | A7,A9 | no upload v1.0; OPRF v1.1 | network capture; design review |
| Retention | A4,A10 | TTL, purge, audit | clock/device tests |
| Supply chain | A11 | SBOM, signing | CI evidence |
| Incident response | A3,A5 | runbooks, on-call | tabletop exercise |

## 3.8 Триггеры пересмотра

- Добавление групп/MLS, contact discovery, web, backup, платежей, голоса/видео.
- Смена push/SMS/KMS/cloud провайдера.
- Изменение retention, legal hold, новых юрисдикций.
- Инцидент или новая техника атаки (в т.ч. квантовая).
- Изменение libsignal/протокола или auth-факторов.
- Расширение прав администраторов/support.
