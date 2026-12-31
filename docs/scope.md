# 1. Scope, требования и границы продукта

## 1.1 Назначение документа

Документ фиксирует scope v1.0, предположения, нефункциональные требования и
критерии, по которым продукт можно считать production-готовым. Все отступления
от исходного задания перечислены здесь и продублированы в
[deviations.md](deviations.md) с risk/mitigation/deadline.

## 1.2 Продуктовая модель

Tessera — messenger с E2EE, в котором **сервер не является хранилищем истории**.
Единственное исключение, прямо разрешённое требованиями, — транспортный буфер
зашифрованных envelopes на срок не более 7 суток. Сервер видит:

- идентификатор получающего устройства (opaque routing id);
- ciphertext и его размер;
- служебные timestamps создания/истечения;
- факт ack и служебный статус;
- транзитно, во время API-запроса, — аутентифицированный аккаунт отправителя и
  IP-адрес для rate limiting/anti-abuse. Эти данные не записываются в
  привязке к envelope и не используются для построения social graph.

Сервер **не видит**: plaintext, имена/телефоны контактов в envelope, тексты
сообщений, имена файлов, thumbnails, ключи расшифровки, историю чатов.

## 1.3 Scope v1.0

### Функциональный scope

| ID | Требование | v1.0 |
|---|---|---|
| F-01 | Регистрация по E.164-номеру с подтверждением владения; альтернативный идентификатор не входит в v1.0 | да |
| F-02 | Passkey/WebAuthn как phishing-resistant фактор, обязательная проверка user verification; discoverable credentials | да |
| F-03 | TOTP как обязательный второй фактор после passkey | да |
| F-04 | SMS только для подтверждения номера при регистрации и как аварийный fallback; без обхода passkey+TOTP; с явным предупреждением | да, ограниченно |
| F-05 | Одноразовые recovery-коды | да |
| F-06 | Подтверждение входа на новом устройстве с доверенного устройства | да |
| F-07 | Step-up authentication для чувствительных операций | да |
| F-08 | Список активных сессий/устройств, отзыв устройства и всех сессий | да |
| F-09 | Защита от brute force, credential stuffing, account enumeration | да |
| F-10 | 1:1 переписка, E2EE | да |
| F-11 | Групповые чаты | **нет, v1.1** (MLS; DEV-001) |
| F-12 | Текст, файлы, изображения, медиа с клиентским шифрованием; лимиты и chunking | да |
| F-13 | Офлайн-доставка через encrypted envelopes, TTL ≤ 7 суток, удаление после ack | да |
| F-14 | Локальная зашифрованная история с автоудалением через 7 суток | да |
| F-15 | Push без текста, имени отправителя и вложений; generic signal | да |
| F-16 | Мультиустройство: per-device ключи, отдельные envelopes на каждое устройство; новое устройство начинает с пустой историей | да |
| F-17 | Настройки приватности: удалить историю, удалить аккаунт, отозвать устройства, отключить уведомления, управлять разрешениями | да |
| F-18 | Импорт контактов с privacy-preserving discovery | **нет в v1.0** (DEV-002); ручное добавление по одному номеру |
| F-19 | Safety numbers / key verification, предупреждение при смене ключа | да |
| F-20 | Мультиустройство без серверной синхронизации истории; encrypted backup отсутствует | да |
| F-21 | Ответ на legal request только в пределах данных, которые реально есть у сервера | процедура, см. runbooks |

### Нефункциональный scope

- Android 10 (API 29)+, Kotlin, Compose, Keystore/StrongBox.
- iOS 15+, Swift, SwiftUI, Keychain/Secure Enclave.
- TLS 1.3, certificate pinning (2 pins: active + backup), HSTS, no cleartext.
- Backend: stateless API за TLS; durable account/KMS metadata в PostgreSQL;
  relay envelopes — только в отдельном relay-хранилище с TTL, без backup.
- SLO, мониторинг без PII, on-call, runbooks, incident response.
- CI: SAST, DAST, SCA, secret scanning, SBOM CycloneDX, signed artifacts.
- Staged rollout с feature flags и откатом.

## 1.4 Явно вне scope v1.0

- Группы/MLS (v1.1).
- Веб-версия с историей.
- Серверный поиск по сообщениям, серверные бэкапы переписки.
- Синхронизация истории между устройствами и encrypted backup.
- Server-side key escrow / восстановление переписки.
- Анонимные учётные записи без телефона.
- Мессенджер для незащищённых устройств (root/jailbreak policy — см. ниже).
- Каналы/боты/публичные группы, платежи.
- Федерация с другими серверами.
- Секретный голос/видео (если появится — отдельный протокол и аудит).

## 1.5 Security-требования (сводка)

1. **E2EE обязательна.** Сообщение не может быть отправлено без установленной
   E2EE-сессии. Plaintext не покидает процесс приложения в сеть.
2. **Ключи.** Identity/session keys создаются на устройстве. На диске они
   хранятся только в hardware-wrapped виде. Сервер не получает приватные ключи.
3. **Key change.** Смена identity key собеседника никогда не silent: UI
   показывает предупреждение, отправка блокируется до подтверждения safety
   number или явного перезапуска сессии.
4. **Transport.** Только TLS 1.3. Pinning действует на API и relay WS. HTTP
   redirect на HTTPS на API отсутствует; HSTS с `includeSubDomains`, preload —
   после стабилизации домена.
5. **Auth.** Passkey + TOTP обязательны; SMS не является заменой passkey.
   Все чувствительные действия требуют step-up. Refresh tokens ротируются,
   при повторном использовании отзывается вся family.
6. **Brute force / enumeration.** Rate limiting на уровне edge и сервиса,
   device attestation, единые ответы, задержки/капчи на edge, блокировка
   перебора TOTP/OTP, постоянный мониторинг аномалий.
7. **Secrets.** Только KMS/HSM/Keystore/Keychain/SE. В репозитории секретов
   нет. Логи, crash reports, analytics и push не содержат PII и контента.
8. **Retention.** Envelopes ≤ 7 суток, удаление после ack и по TTL. Локальная
   история ≤ 7 суток. Audit — с минимизацией и отдельным сроком.
9. **Attestation.** Android Play Integrity и iOS App Attest применяются
   риск-ориентированно; отказ attestation не должен создавать account
   enumeration. Политика блокировки — конфигурируемая.
10. **Root/jailbreak.** Приложение не обещает защиту от компрометированного
    устройства. Оно обнаруживает признаки и применяет политику: блокировка
    чувствительных операций/предупреждение; не является защитой от
    высококвалифицированного атакующего с физическим контролем. Это отражено
    в threat model.

## 1.6 Требования к приватности

- Минимизация метаданных: не хранить sender, social graph, contact graph.
- Не использовать контент/контакты для аналитики и рекламы.
- Не подключать рекламные/аналитические SDK, собирающие идентификаторы.
- Crash reports: только санитизированный stack trace и технические поля;
  `beforeSend` scrub, запрет сообщений, имён, номеров, токенов, путей к
  файлам. Crash reporting включается пользователем? В v1.0 — безопасный
  opt-in/opt-out, зафиксировать в privacy policy. Агрегированная телеметрия
  без PII — opt-out; crash reports — opt-in до GA.
- Разрешения запрашиваются после объяснения: контакты (в v1.1), камера,
  фото/медиа, микрофон, уведомления. Приложение работает без контактов.
- Удаление аккаунта доступно in-app, с предупреждением о необратимости и
  удалением криптоключей/устройств/токенов.
- Cloud backup локальной БД выключен; при включении пользователем — только
  пользовательским ключом вне сервера. В v1.0 функция не реализована, а
  backup исключён на уровне ОС.

## 1.7 Ограничения платформ и принятые решения

1. **libsignal лицензия.** `@signalapp/libsignal-client` и его мобильные
   релизы распространяются под AGPL-3.0-only. Использование в закрытом
   продукте требует юридического решения (AGPL-совместимая лицензия продукта
   или отдельное соглашение). Это не технический, а продуктово-юридический
   блокер; зафиксирован в `DEV-009`.
2. **Secure Enclave не умеет X25519.** Identity keys libsignal —
   Curve25519/X25519. SE генерирует только P-256. Требование «identity/session
   keys в hardware-backed storage» реализуется как hardware-wrapped storage:
   SE/StrongBox/TEE-ключ шифрует ключевой материал at rest; session keys
   находятся внутри SQLCipher, DEK которого обёрнут hardware-ключом.
   Non-exportability для X25519 на iOS недостижима без замены протокола.
   Компенсация: минимизация времени жизни, lock on background, no backup.
   См. `DEV-003`.
3. **Фоновое удаление.** Android WorkManager и iOS BGTaskScheduler не дают
   жёсткой гарантии точного времени. Удаление выполняется при каждом запуске,
   по таймеру в foreground, в background-задаче и по push cleanup-сигналу;
   на iOS worst-case — до следующего запуска/пробуждения ОС. См. `DEV-004`.
4. **Push.** FCM/APNs не гарантируют доставку data-only сообщений; generic
   alert может показываться ОС. Выбор: generic notification без контента;
   приложение не кладёт sender/текст в payload. Локальное уведомление также
   generic по умолчанию. См. `DEV-005`.
5. **Группы.** В v1.0 отсутствуют. Нельзя «частично» внедрить MLS без
   изменения протокола, UX и тестового покрытия. См. `DEV-001`.
6. **Contact discovery.** В v1.0 отсутствует, чтобы не выдать keyed-hash за
   полноценную PSI и не загружать raw-контакты. См. `DEV-002`.
7. **Key transparency.** В v1.0 нет публичного лога ключей. Защита от
   подмены ключа сервером — safety numbers и предупреждение о смене. TOFU для
   первого контакта остаётся. См. `DEV-006`.
8. **Envelopes и backup.** Relay-хранилище не имеет backup/PITR по дизайну.
   Падение региона/кластера может привести к потере недоставленных envelopes;
   sender повторяет отправку, пока у него есть локальная запись (≤ 7 суток).
   Это осознанный trade-off: лучше потерять transport-буфер, чем хранить
   переписку или её бэкапы. См. `DEV-007`.
9. **Метаданные.** Сервер видит IP, время, размеры и routing ids во время
   соединения, потому что это нужно для доставки/anti-abuse. Он не должен
   сохранять sender↔recipient в привязке к контенту. Sealed sender не входит
   в v1.0. См. `DEV-008`.
10. **Root/jailbreak.** Полная защита невозможна; attestation и root-detection
    снижают риск, но не устраняют. См. threat model.

## 1.8 Definition of Done (адаптированный)

Продукт считается production-готовым только при выполнении всех пунктов:

- [ ] Сервер не содержит таблиц/файлов/бэкапов/логов с историей переписки.
- [ ] Нет ключей расшифровки у сервера; подтверждено tests + security review.
- [ ] Envelopes удаляются по ack и TTL; backup/PITR для relay отключены;
      проверено тестом и аудитом конфигурации.
- [ ] Локальная история, вложения, thumbnails, FTS, уведомления удаляются
      через 7 суток; проверено на Android и iOS, включая background.
- [ ] TLS 1.3 + pinning, HSTS, no cleartext; packet capture не содержит
      plaintext.
- [ ] 2FA обязательна; passkey+TOTP; new-device approval; step-up.
- [ ] Контакты не загружаются raw; приложение работает без разрешения.
- [ ] Android 10+ / iOS 15+ device matrix пройдена.
- [ ] SLO, алерты, runbooks, on-call, incident response утверждены.
- [ ] SAST/DAST/SCA, MASVS/MASTG, pentest, privacy review, app store readiness.
- [ ] Нет stub/mock-криптографии и незадокументированных компромиссов.
- [ ] Все `DEV-*` либо закрыты, либо формально приняты владельцем продукта с
      датой и компенсирующими мерами.

## 1.9 Трассировка требований

| Требование | Где реализовано/спроектировано | Проверка |
|---|---|---|
| Сервер не хранит сообщения | architecture, data model, relay миграции | тест `relay.test.ts`, схема БД, code review |
| E2EE 1:1 | libsignal integration, crypto spec | vector tests, packet capture, server cannot decrypt |
| TTL ≤ 7 суток | relay store, retention job | integration/clock tests |
| Локальное 7-суточное удаление | mobile storage layer | E2E/device tests |
| Auth 2FA | auth contract + mobile flow | integration tests, manual/automated WebAuthn |
| Push generic | push service contract | payload capture test |
| Нет raw contacts | no contact upload endpoint | network capture, code review |
| Safety numbers | libsignal fingerprint | manual/e2e |
| TLS pinning | mobile network layer | MITM proxy test, release build |

## 1.10 Открытые продуктовые решения (требуют владельца)

1. Юридическая модель AGPL/libsignal (см. `DEV-009`).
2. Регионы развёртывания и провайдеры (KMS/HSM, SMS, push) — влияют на
   residency и privacy.
3. Политика root/jailbreak: soft warning или блокировка чувствительных
   операций.
4. Политика crash reporting: полностью выключен или opt-in.
5. Срок хранения юридически значимых audit-логов (предложение: 365 суток,
   без PII).
6. Срок и порядок account recovery при утрате всех факторов.
