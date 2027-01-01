# 6. Мобильные приложения

> **Статус (2026-12-30).** Android `:core` реализован как отдельный Gradle
> module: libsignal 0.86.5, SQLCipher 4.17, Android Keystore (StrongBox при
> наличии), DPoP, relay client, 7-day retention, safety numbers/QR; 82 unit
> tests и 10 core instrumentation-тестов на API 37 emulator (schema v7, deleteConversation/localBlocks/purgeAll) наблюдались, плюс 1
> Compose UI test (API37 observed) (SQLCipher
> at-rest; Keystore fail-closed, StrongBox физически не проверен). Auth API
> client (`TesseraAuthClient`, passkey JSON exchange, TOTP/Argon2 utilities)
> реализован и покрыт JVM-тестами; добавлены public prekey bundle/resolve/
> upload, конвертация серверного bundle в libsignal, refresh relay-токена по
> 401 и SMS fallback для lost TOTP (passkey ticket + phone) и lost passkey
> (TOTP first + phone) → recovery ticket, не login; `ChatTransport`/`EnvelopeCodec` выполняют 1:1
> send/receive/ack с аутентификацией sender header по device identity
> directory. Android `:app`
> содержит auth/account UI и 1:1 chat UI
> (registration, login, pending/approve, devices, recovery, step-up; contact
> book по routing id/QR scan + свой contact QR, chat list/thread, local contact rename, clear local history, local block, device rename, WS wake, schema v7, SMS lost-TOTP and
> lost-passkey fallback; 36 JVM тестов (ChatViewModel через fake ChatBackend;
> attachment send/retry/decrypt core);
> AuthViewModel push sync/logout);
> chat UI проверен Compose UI test с fake ChatBackend (API37 observed); real backend не
> проверен); passkey/Credential Manager, HTTPS pins и
> реальный backend не проверялись E2E. **Text messages fan-out по active devices
> и self-device text sync реализованы; attachments (4 MiB, chunks through Signal, file picker/save)
> реализованы с recipient fan-out и self-device attachment sync (independent
> key/AAD на устройство, per-device retry) реализованы, но не проверялись E2E
> (DEV-020); delivery/read receipts best-effort реализованы (DEV-021); FCM push client (token/worker/local generic
> notification) реализован, но не проверялся с реальным Firebase; DPoP
> WebSocket wake реализован как trigger для pull.**
> Текущий Android attachment transport: 4 MiB / 16 chunks per device, 60 chunk
> uploads per send (client check), recipient fan-out, self-device attachment sync,
> файл picker + Save через SAF; per-device retry есть; нет thumbnails, preview, resume, multi-file и
> AV (DEV-020). Разделы ниже описывают целевой дизайн, а не полностью
> реализованный объём.
> iOS `TesseraCore` source: libsignal 0.110.0, SQLCipher 4.22, Secure Enclave,
> DPoP, relay client, DPoP WebSocket wake, retention, app attestation, TesseraSession bootstrap/reopen, LocalContacts and conversation summaries, auth core (SMS/passkey/TOTP/refresh/devices/recovery/push-token), PasskeyCeremony (ASAuthorization), APNs PushNotificationCoordinator, text/attachment chat transport (fan-out/self-sync/receipts/per-device copies/retry), Android-compatible AttachmentCipher; 50 тестов написаны, macOS CI job `ios-core-build`
> **observed green 2027-01-01** (Xcode 26.0.1, 50 core + 7 app tests; нет Xcode в локальном окружении). iOS XcodeGen app target/SwiftUI auth+chat/settings/recovery UI, contact QR add/my QR, local contact rename, local chat deletion, local contact removal, clear local history, local block, support-email report link, TOTP reset, device rename, local safety-number/QR verification, new-device approval gate, passkey+TOTP step-up и account deletion добавлены с 7 app unit-тестами как unsigned simulator tests; signed app/TestFlight/device tests, associated-domain provisioning, recovery E2E, account deletion E2E, thumbnails/AV и WS lifecycle не подтверждены. Не считать
> мобильный клиент production-ready; см. `android/README.md`,
> `ios/README.md` и `DEV-011`/`DEV-016`.

## 6.1 Общая модель

Обе платформы реализуют один и тот же протокол и контракт API, но используют
нативные crypto/storage API. Никакого общего JavaScript-слоя с секретами.
Архитектура: offline-first, слои

```text
UI (Compose / SwiftUI)
  ↕ ViewModel / Observable
Domain (use cases): Auth, Conversations, Messages, Attachments, Devices, Privacy
  ↕
Core:
  Crypto (libsignal, attachment AES-GCM, safety numbers)
  Storage (SQLCipher, KeyStore/SecureEnclave wrappers, key rotation)
  Transport (API client, DPoP, TLS pinning, WebSocket, retry/backoff)
  Notifications (generic local notifications)
  Contacts (v1.1; no permission required for core)
  Telemetry (redaction, opt-in)
```

Запрещено:

- логировать plaintext/ключи/токены/телефоны/имена файлов;
- использовать единственный общий key/value store вместо SQLCipher для
  истории;
- хранить plaintext в кэше, thumbnail, temp, crash dump, clipboard
  (clipboard используется только по явному действию и с пометкой/очисткой);
- включать debug-логи/WebView/Stetho/analytics в release;
- делать fallback на plaintext/HTTP при ошибках.

## 6.2 Android (Kotlin, API 29+)

### Стек

- Kotlin 2.x, Jetpack Compose (Material 3), coroutines/Flow.
- libsignal-android (официальные Kotlin/Java binding) версии, совместимой с
  crypto spec; AGPL.
- SQLCipher for Android (net.zetetic:sqlcipher-android), Room поверх
  SQLCipher? Room поддерживает `SupportSQLiteOpenHelper`; можно использовать
  Room с зашифрованной БД. Без Room — DAO на SQLCipher. Рекомендуется Room с
  SQLCipher factory, но ключ передаётся только через hardware-wrapped DEK.
- Android Keystore (AES-GCM, StrongBox при наличии), BiometricPrompt.
- OkHttp (TLS 1.3, CertificatePinner), Retrofit/Kotlinx Serialization,
  WebSocket. Pinning — на release; debug — только отдельный flavor с явным
  предупреждением (не shipped в production).
- WorkManager для TTL cleanup/replenishment/retry; foreground service не
  используется без необходимости.
- Credential Manager / WebAuthn API (androidx.credentials + Digital
  Credential API) для passkeys; TOTP generator.
- No Google Play Services dependency для критичных функций, кроме Play
  Integrity/при необходимости push. FCM optional? Push нужен; без GMS
  приложение работает через pull, но уведомления хуже. Это продуктовое
  ограничение; задокументировать.
- Crash reporting: self-hosted Sentry SDK с `beforeSend` scrubbing или
  собственный минимальный reporter; в release — opt-in.

### Storage

- `KeystoreKeyRepository`: создаёт AES-256-GCM KEK в Keystore
  (`setIsStrongBoxBacked` при наличии; проверяет `KeyInfo.
  isInsideSecureHardware`). Wrapped DEK — в `EncryptedSharedPreferences`?
  AndroidX Security deprecated; лучше собственный файл с ciphertext+nonce,
  integrity защищена GCM и Android app sandbox, ключ — в Keystore. Не
  хранить plaintext DEK.
- SQLCipher: `PRAGMA key`, `cipher_memory_security=ON`, `secure_delete=ON`,
  `journal_mode=WAL`. WAL шифруется SQLCipher. Passphrase = raw 32-byte DEK
  (hex/blob), не строка с низкой энтропией.
- Схема таблиц (локальные):

```text
account_state(id, device_id, routing_id, ...)      -- metadata
conversations(id, peer_account_id, peer_device_id, safety_state, ...)
messages(id, conversation_id, direction, msg_id, sent_at, received_at,
         expires_at, ciphertext_payload, status, ...)   -- payload E2EE?
attachments(id, message_id, file_id, chunks_json, key_ref, state, size, ...)
chunks(file_id, idx, ciphertext, expires_at)
thumbnails(file_id, ciphertext_blob, expires_at)
keys / session_records / prekeys / identity                   -- encrypted
local_fts(message_id, text)                                  -- encrypted DB only
```

Локально можно хранить уже расшифрованный текст внутри SQLCipher (это
необходимо для UI/поиска) — но он защищён шифрованием БД и hardware-wrapped
DEK. Альтернатива — хранить ciphertext и расшифровывать при показе; тогда
local FTS невозможен. Для v1.0 выбираем: локальная история расшифрованного
контента в SQLCipher; сервер plaintext не получает. Это соответствует
требованию «зашифрованная локальная БД». Plaintext в памяти/UI неизбежен.
- Ключи libsignal хранятся в зашифрованной БД; DPoP — отдельно в Keystore.
- `allowBackup=false`; `dataExtractionRules` исключает всё; `usesCleartextTraffic=false`;
  Network Security Config: cleartext forbidden, pinning trust anchors? Pinning
  через OkHttp. Debug-overrides не в release.
- Screenshot policy: `WindowManager.LayoutParams.FLAG_SECURE` для чатов;
  recents — `setRecentsScreenshotEnabled(false)` API 33+ / FLAG_SECURE;
  настраиваемо политикой продукта (по умолчанию включено). Это не защищает
  от внешней камеры.

### Lifecycle/cleanup

- При старте, unlock, выходе из foreground, по WorkManager (periodic 15 min
  minimum; фактически ОС может задержать) — `purgeExpired(now)`:
  messages `expires_at <= now`, attachments, chunks, thumbnails, FTS rows,
  notifications, temp/cache, orphan keys; VACUUM на батарее/зарядке.
- TTL = received_at + 7 суток (или created_at? Для истории сообщения —
  время получения/отправки; сервер не управляет). Сообщения, отправленные
  локально, тоже удаляются через 7 суток.
- Уведомления: при purge отменить notifications по message id (notification
  id хранится локально); при logout/account delete — cancelAll.
- Crypto-erase при logout/delete: удалить БД и ключи SE/Keystore/DEK,
  SharedPreferences, кэш, thumbnails, temp; отозвать refresh; push token
  удалить на сервере. На Android — `deleteDatabase`, файлы, Keystore alias.
  Для flash-носателя физическое затирание не гарантируется; крипто-стирание
  ключей делает остатки нечитаемыми.
- Background receive: FCM data-only → WorkManager job → pull → decrypt →
  persist → generic local notification. Если процесс убит, data-only может
  быть задержан; pull при следующем запуске. Текст в FCM не передаётся.
  Для надёжности можно использовать FCM notification с generic текстом; это
  решение продукта; payload всё равно generic. Локальное уведомление —
  generic by default, настраиваемый показ имени отправителя (default off).
- Attachments download: WorkManager foreground (для больших) с exponentials
  backoff; chunk retry; resume; integrity check; cache cleanup. Не запускать
  бесконечные циклы; экономия батареи/трафика.
- WebSocket: только foreground/кратковременно; reconnect with jitter;
  heartbeat; no persistent wakelock.

### Экраны

1. Onboarding: объяснение E2EE/no history/7 дней, выбор языка, phone entry,
   SMS verification, warning about SMS, passkey creation, TOTP enrollment
   (QR/secret + recovery codes), permissions explanation (notifications;
   contacts optional later).
2. Auth: passkey login, TOTP, recovery code, new-device pending/approval,
   step-up sheet.
3. Chats: list (local only), search (local FTS), empty state, create chat by
   handle/phone invite.
4. Chat: message list, composer, attachments, recording? v1 files only;
   safety number/key verification entry; key change banner (blocking send
   until resolved), expiry indicator, delivery/read state if E2EE receipt.
5. Attachments: picker, size/limit warning, progress, cancel/retry, open
   with secure viewer, export with warning.
6. Settings: privacy (notifications, screenshot protection, local retention
   explanation, delete history/account), security (2FA, passkeys, TOTP,
   recovery codes, sessions/devices, safety numbers), permissions, about.
7. Devices: list, current, last seen, approve pending, revoke, revoke all.
8. Account deletion: step-up, explanation of irreversibility and 7-day/
   server envelope retention, confirm.
9. Safety number: QR/scan, compare; mark verified.
10. Error/offline states: no network, no contacts permission, attestation
    warning, root/jailbreak warning.

Онбординг требует, чтобы пользователь сохранил recovery codes; без этого
нельзя завершить (кнопка «Я сохранил» + проверка 1 кода). TOTP seed
показывается с предупреждением. Passkey — discoverable; если authenticator
не поддерживает, показать объяснение и предложить security key/другой
authenticator; fallback SMS не должен обходить TOTP/passkey.

### Accessibility/localization

- Compose semantics, TalkBack, content descriptions, dynamic font, contrast,
  touch targets ≥48dp, RTL. Ошибки не только цветом; timeouts достаточны.
- Строки в ресурсах, no hardcoded UI strings; даты/числа — locale-aware.
- Языки v1.0 (предложение): ru, en; архитектура — все строки ресурсные.
- Локализация privacy/consent/2FA warnings обязательна до запуска в
  соответствующем регионе.
- Secure screen + TalkBack: не раскрывать content в accessibility events
  сверх необходимого; уведомления generic.

## 6.3 iOS (Swift, iOS 15+)

### Стек

- Swift 5.9+, SwiftUI, Combine/AsyncSequence.
- libsignal Swift Package exact `0.110.0`, product `LibSignalClient`, AGPL.
- `SQLCipher.swift` 4.22.0 (прямой C API, не GRDB); key через SE-wrapped DEK.
- Реализованный source: `ios/Sources/TesseraCore` — 32 Swift-файла,
  50 тестов написаны, но не запускались; TesseraSession bootstrap/reopen,
  LocalContacts/conversation summaries, AuthClient+recovery+push-token/TOTP/
  Argon2id/App Attest, PasskeyCeremony, PushNotificationCoordinator,
  text/attachment ChatTransport with per-device copies/retry, RelayWakeClient и
  Android-compatible AttachmentCipher есть. Добавлены XcodeGen app target
  `ios/TesseraApp`, 7 app unit-тестов и SwiftUI auth/recovery/chat/settings UI
  with local safety-number/QR verification; signed
  app/TestFlight/device tests, associated-domain entitlement, recovery E2E,
  WebSocket lifecycle, thumbnails/AV и group/MLS отсутствуют.
- Keychain/Secure Enclave (CryptoKit), LocalAuthentication (biometrics),
  AuthenticationServices (passkey/WebAuthn), CryptoKit AES-GCM.
- URLSession with custom `URLSessionDelegate` for SPKI pinning (TLS 1.3);
  `URLSessionWebSocketTask` for WSS, pinning same session; `NWPathMonitor`.
- BackgroundTasks (`BGAppRefreshTask`, `BGProcessingTask`) для purge;
  push via APNs (`content-available`/generic alert); no message content.
- Contacts framework — v1.1; permission only after explanation; app works
  without.
- Crash: opt-in self-hosted Sentry, scrub; no third-party ad SDK.
- App Intents/Widgets? Не в v1.0. Share extension? Не в v1.0 (риск
  обхода E2EE). Уведомления только в приложении.

### Storage/hardening

- SE P-256 KeyAgreement key in Keychain (`kSecAttrTokenIDSecureEnclave`,
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, access control). Derive
  wrapping key via ECDH+HKDF; wrap DEK AES-GCM. Keychain items for DB blob.
- SQLCipher DB in Application Support with file protection; exclude from
  iCloud backup (`URLResourceValues.isExcludedFromBackup = true`).
- Disable iCloud backup of app data; Keychain items `ThisDeviceOnly`.
- `UIApplication.isIdleTimerDisabled` not used; app switcher privacy overlay
  / blur for chat screens; screenshot detection `userDidTakeScreenshotNotification`
  (iOS не умеет полностью блокировать скриншоты). Политика: blur/hide content
  при background; screenshot warning/notification; cannot prevent capture.
- Jailbreak detection: сигнал риска, не гарантия; не блокировать полностью
  вход без политики product.
- APNs: no text/sender. Generic alert/local notification. Rich notifications
  with attachments запрещены (нельзя preview content).
- Background purge: best-effort BGTask; точное время не гарантировано.
  Обязательный purge на launch/foreground/background transition. Push
  cleanup signal (generic) может инициировать purge, но не гарантирован.
  Это DEV-004.

### Экраны

Те же, что Android, плюс platform-specific:
- Face ID/Touch ID/Optic ID для unlock/step-up;
- Passkeys via AuthenticationServices;
- iOS share sheet export с предупреждением;
- Secure Enclave unavailable (симулятор) — только dev build, не release;
  production app не должна работать с software-only KEK.
- App Store privacy labels reflect no tracking, data linked to user (phone,
  auth, diagnostics opt-in), no message content. Data Safety/Google Play
  аналогично.

### iOS build/verify

На Windows iOS-код не собирается; требуется macOS/Xcode 26 (Swift 6.2), provisioning,
signing, notarization? iOS app distribution via App Store/TestFlight, not
notarization. CI job `ios-core-build` (macOS 15, Xcode 26.0.1, iOS Simulator)
observed green 2027-01-01 (50 tests). В этом окружении iOS-модули —
reference source; сборка/тесты должны быть выполнены и отчёты приложены.
Не считать их проверенными.

## 6.4 Push-модель

- FCM (Android) data-only high priority `{"t":"wake"}`; приложение делает
  pull и показывает локальное generic уведомление. Для надёжности, если
  product policy разрешает, — FCM notification с generic `title/body` и
  `channel_id`, но без sender/text/attachment. Push provider не получает
  ciphertext и sender.
- APNs (iOS): `content-available:1` + generic `alert` (`loc-key`) без
  sender/text; `mutable-content` не нужен и не использовать для загрузки
  контента. Silent push не гарантирован; при неудаче приложение получит
  envelopes при следующем запуске/фоне.
- Сервер не кладёт message id/ack/sender; только routing token и generic.
  Count/coalescing: не более одного wake в T, чтобы не раскрывать объём;
  приложение показывает «New message» или локальное. Generic.
- Пользователь может отключить уведомления в настройках приложения и ОС;
  приложение уважает оба. Push token удаляется при logout/disable; ротация
  при переустановке. No advertising ID.

## 6.5 Contacts (v1.1)

- Permission request после onboarding-экрана «зачем контакты»; отказ —
  приложение полноценно, ручное добавление.
- Нормализация E.164 локально; raw numbers не загружаются.
- OPRF+Bloom discovery (см. crypto/architecture), no graph on server. Кэш
  контактов — SQLCipher. Пользователь может удалить импорт.
- Контакты не используются для аналитики/рекламы. Не синхронизировать с
  сервером.
- В v1.0 реализован только локальный список/ручное добавление (если
  выбранный пользователем handle известен). Импорт отключён.

## 6.6 Тестирование на устройстве

- Матрица: Android 10/11/12/13/14/15 (минимум 10, 3 вендора), iOS 15–18,
  устройства с/без StrongBox, с/без Face ID, с/без GMS.
- Сценарии: kill во время отправки; потеря сети; авиарежим; смена часов;
  заполнение диска; low battery/Doze; background purge; receipt; push
  payload capture; screenshot; lock; account delete; device revoke; recovery.
- UI automation: Espresso/Compose + XCTest; screenshot golden? Для
  privacy-чувствительных экранов — manual review.
- No plaintext in logcat/OSLog/console; проверить `adb logcat`, Console,
  crash artifacts. SQLite file inspection (device with root) — DB encrypted.
- App store pre-submission: privacy labels, Data Safety, account deletion,
  permission rationale, age rating, export compliance (encryption), AGPL
  compliance (if applicable).

## 6.7 Открытые вопросы

- AGPL/libsignal (юридический).
- Политика screenshot protection (блокировать vs предупреждать).
- Push FCM dependency для устройств без GMS.
- TOTP seed backup/export: если пользователь потеряет телефон и recovery
  codes, аккаунт невосстановим. UX должен явно предупредить.
- Срок и UX 72h recovery delay.
- Языки/локализация.
- Доступность для screen readers при скрытии контента.
