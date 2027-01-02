# Android client: `:core` + `:app`

Статус: **реализованы библиотечный core, auth/account UI и 1:1 chat UI**, но
это не законченный мессенджер. App покрывает registration, login, passkey/TOTP
onboarding, recovery, pending recovery cancel, pending/approve, devices, step-up, recovery-code rotation, contact book по
routing id/QR scan + свой contact QR, local contact rename, local chat/contact removal, clear local history, local block, support-email report link, TOTP reset, backup passkey, passkey list/remove/rename, device rename, chat list/thread с polling, attachments (4 MiB, Signal chunks),
DPoP WebSocket wake и FCM push client (token registration, WorkManager wake
pull, local generic notification); **contact discovery отсутствует; вложения
4 MiB с recipient fan-out, attachment self-device sync и per-device retry
(DEV-020); FCM не проверен с реальным Firebase; production signing key/Play
App Signing не настроены**. Chat UI проверен Compose UI test с fake ChatBackend
(API37 наблюдался), real backend/E2E не проверен. Passkey/Credential Manager, HTTPS pins и реальный backend
не проверялись E2E. Не считать готовым к релизу; см. корневой
[README](../README.md) и [docs/deviations.md](../docs/deviations.md), `DEV-016`.

## Проверенные результаты

На 2026-12-30 (Windows, JDK 21, Android SDK 35, Gradle wrapper 8.11.1,
API 37 google_apis_playstore x86_64 emulator):

```powershell
cd android
.\gradlew.bat :core:testDebugUnitTest :core:assembleDebug --no-daemon --offline
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug --no-daemon --offline
.\gradlew.bat :app:bundleRelease --no-daemon
.\gradlew.bat :app:androidSbom --no-daemon
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-instrumentation.ps1 -Offline
```

Скрипт собирает test APK, ставит его через `adb install` и запускает
`am instrument`. Прямой `am instrument` полезен, если `connectedDebugAndroidTest`
блокируется на загрузке внешней зависимости; в этом окружении использован
именно этот путь.

- `:core:testDebugUnitTest`: **84 tests, 0 failures** (attachment,
  DPoP, AuthApi/device registration, prekey/resolve/upload/device identity,
  TOTP/Argon2, relay client + 401 token refresh, retention policy, libsignal
  session store/server-bundle conversion, EnvelopeCodec, ChatTransport
  send/receive/reply + forged sender-header rejection + blocked-sender
  ack/drop before decryption, safety-number
  match/verify, DPoP WebSocket wake over pinned TLS). Отчёт:
  [chat-core transport evidence](../docs/evidence/2026-12-30-android-chat-core.md).
- `:app:testDebugUnitTest`: **38 tests, 0 failures** (ViewModel
  initialization/fail-closed, passkey login device-id suggestion, SMS
  lost-TOTP/lost-passkey recovery state, full 72h recovery, pending recovery cancel, recovery-code rotation, TOTP reset, backup passkey, passkey list/remove/rename, device rename, push sync on home/logout, WebAuthn
  userHandle parsing, contact QR payload/parser, Play Integrity nonce vector, and ChatViewModel
  send/attachment/retry/self-sync peer, contact rename, local chat deletion, clear history, contact removal and local block against a fake ChatBackend). Отчёт:
  [app auth UI evidence](../docs/evidence/2026-12-30-android-auth-app.md),
  [contact QR evidence](../docs/evidence/2026-12-31-android-contact-qr.md),
  [safety-number QR evidence](../docs/evidence/2026-12-31-android-safety-number-qr.md),
  [full 72h recovery evidence](../docs/evidence/2026-12-31-android-full-recovery.md),
  [recovery-code rotation evidence](../docs/evidence/2026-12-31-recovery-code-rotation.md),
  [contact rename evidence](../docs/evidence/2026-12-31-contact-rename.md),
  [local chat deletion evidence](../docs/evidence/2026-12-31-local-chat-deletion.md),
  [contact removal evidence](../docs/evidence/2026-12-31-contact-removal.md),
  [TOTP reset evidence](../docs/evidence/2026-12-31-totp-reset.md),
  [local block evidence](../docs/evidence/2026-12-31-local-block.md),
  [Play Integrity challenge binding evidence](../docs/evidence/2026-12-31-play-integrity-challenge-binding.md),
  [clear history evidence](../docs/evidence/2026-12-31-clear-history.md),
  [device rename evidence](../docs/evidence/2026-12-31-device-rename.md),
  [backup passkey evidence](../docs/evidence/2026-12-31-backup-passkey.md),
  [passkey management evidence](../docs/evidence/2026-12-31-passkey-management.md),
  [passkey labels evidence](../docs/evidence/2026-12-31-passkey-labels.md).
- `:core:assembleDebug`: успешно, AAR собран; `:app:assembleDebug`: успешно,
  debug APK ~670 MB (все ABI, с FCM). `:app:bundleRelease`/`:app:assembleRelease`
  проходят R8/lintVital: AAB ~182 MB (ABI splits), signed universal release
  APK ~660 MB. Signing hook читает `TESSERA_RELEASE_STORE_FILE`,
  `TESSERA_RELEASE_STORE_PASSWORD`, `TESSERA_RELEASE_KEY_ALIAS`,
  `TESSERA_RELEASE_KEY_PASSWORD`; проверен локальным pilot key, `apksigner`
  verified (APK Signature Scheme v2). Production key/Play App Signing не
  настроены. Evidence:
  [pilot release](../docs/evidence/2027-01-02-android-pilot-release.md) и
  [runbook](../docs/runbooks/android-pilot-release.md).
- `:app:androidSbom`: CycloneDX 1.5, **168 components** из
  `releaseRuntimeClasspath`; включает libsignal/sqlcipher/Firebase/AndroidX,
  local `com.tessera:core`. Без Gradle Plugin Portal (сеть сборки ограничена).
  Evidence: [Android SBOM](../docs/evidence/2026-12-30-android-sbom.md).
- App smoke: API 37 emulator install/launch успешен; пустой debug
  `AUTH_BASE_URL` даёт fail-closed экран **Configuration required** без
  сетевых запросов, `FLAG_SECURE` блокирует screenshot.
- CI job `android-instrumentation` запускает
  `:core:connectedDebugAndroidTest` на API 35 `google_apis_playstore` emulator
  (GitHub-run ещё не наблюдался).
- Instrumentation: **10 core tests + 1 app Compose UI test, 0 failures** на
  API 37 emulator (schema v6,
  `deleteConversationRemovesOnlyThatConversationAndItsDependents`,
  `localBlocksPersistAndAreClearedWithContact`, `purgeAll`); включая contacts/blocks/conversation
  schema v6 и v1→v6 migration без потери сообщений; app Compose UI test
  `ChatUiInstrumentedTest` с fake ChatBackend теперь выполняется на API 37
  (Espresso 3.7.0, gate снят); CI API 35 pending. SQLCipher
  at-rest (`SQLCipher` header, `PRAGMA secure_delete`, backup disabled) and
  retention cache purge проверены. Это выявило и исправило два реальных дефекта:
  отсутствие `System.loadLibrary("sqlcipher")` и неверный `execSQL` для
  PRAGMA, возвращающих row-set (заменено на `rawQuery`).
  [Compose UI test observed on API37](../docs/evidence/2026-12-31-android-ui-instrumentation-observed.md).
- Keystore instrumentation tests проходят, но **fail-closed/early-return** при
  недоступном hardware-backed ключе; emulator hardware backing не доказан.
  StrongBox/TEE и физические устройства остаются непроверенной матрицей.
  Полный отчёт: [docs/evidence/2026-12-30-android-instrumentation.md](../docs/evidence/2026-12-30-android-instrumentation.md).

## Что реализовано

### Signal (libsignal)

- `org.signal:libsignal-android:0.86.5` (AGPL-3.0-only) + официальный
  `libsignal-client` для JVM unit-тестов. Версия зафиксирована; обновление
  требует SBOM/security review. PQXDH использует Kyber-1024 prekey.
- `TesseraSignalProtocolStore` реализует официальные интерфейсы
  Identity/PreKey/SignedPreKey/Kyber/Session/SenderKey stores.
- `SignalSessionManager`: генерация bundle с one-time/signed/Kyber prekeys,
  конвертация серверного public bundle в libsignal `PreKeyBundle` (включая
  вариант без one-time prekey), генерация upload-пакета prekeys,
  `SessionBuilder.process`, `SessionCipher.encrypt/decrypt`, обработка
  `PreKeySignalMessage`/`SignalMessage`, safety numbers через libsignal
  `NumericFingerprintGenerator`.
- Key-change: `saveIdentity` фиксирует замену, приложение блокирует отправку
  (`KeyChangePendingException`) до `markIdentityVerified`; это TOFU +
  явное предупреждение, не silent key change.
- Никакой собственной реализации X3DH/PQXDH/Double Ratchet/KDF нет.

### Storage

- SQLCipher for Android 4.17.0; локальная схема (сообщения, вложения, chunks,
  thumbnails, sessions, identity/prekeys, FTS) — в зашифрованной БД.
- 256-bit DEK генерируется CSPRNG и хранится только как AES-256-GCM
  ciphertext, обёрнутый Android Keystore ключом. Software-only Keystore ключ
  **отклоняется** (`HardwareKeyUnavailableException`); StrongBox используется
  при наличии, иначе TEE-backed key (проверка `isInsideSecureHardware`).
- `allowBackup=false`, `dataExtractionRules`/`fullBackupContent` исключают
  локальные данные; cleartext запрещён network security config.
- `HardwareKeyVault.wipe()` удаляет wrapped DEK и Keystore alias (crypto-erase).
- Локальная БД — `TesseraDatabase`; production-open отказывает при отсутствии
  hardware-backed ключа.

### Вложения

- AES-256-GCM, chunk 256 KiB, 96-bit random nonce на chunk, AAD связывает
  fileId/index/count/получателя, SHA-256 проверка; ключ файла не пишется на
  сервер и передаётся в E2EE-манифесте (см. crypto spec).
- 13 unit-тестов покрывают границы, tamper, AAD, reorder и chunking.
- Transport: `ChatTransport.sendAttachment` шифрует файл для каждого active
  recipient device отдельным file key/AAD и отправляет каждый chunk отдельным
  Signal-сообщением через opaque relay; `receive` проверяет recipient device и
  идемпотентно сохраняет message/attachment/chunks. Лимит **4 MiB / 16 chunks**
  на устройство и **60 chunk uploads на отправку** (relay envelope/rate limits;
  DEV-020).
- Schema **v6**: `local_attachments` хранит file key (в SQLCipher), owner device
  и SHA-256, `local_contacts.other_devices` — active devices,
  `local_attachment_copies` — per-device copies for retry,
  `local_blocks` — local-only block list; v1→v6 migration
  data-preserving. `ChatBackend`/`ChatViewModel`
  отдают отправку, `LocalAttachment` и decrypt.
- UI: SAF file picker, `Attach file (max 4 MB)`, generic attachment bubble,
  `Save` через `CreateDocument`; файл расшифровывается только если есть все
  chunks. Text messages fan-out по active devices и self-device text sync;
  attachments — recipient fan-out и self-device attachment sync; per-device
  retry не реализован; нет thumbnail/AV и resumable upload.
  Evidence: [attachments](../docs/evidence/2026-12-30-android-attachments.md).

### Transport / DPoP

- `RelayClient`: upload/pull/ack по контракту API, base64url, idempotency,
  access+DPoP headers, no logging/caching interceptors. При 401 и
  `RefreshingAccessTokenProvider` — один refresh и один retry с новым DPoP
  `ath`; идемпотентность сохраняется тем же `Idempotency-Key`.
- `RelayClientFactory`: только HTTPS, TLS 1.3, **ровно 2 SPKI pins**
  (active+backup), redirects/SSL redirects/retries disabled, pin failure —
  hard fail. HTTP/fallback не предусмотрен.
- DPoP proof ES256 с `htm`, `htu`, `iat`, `jti`, `ath`; ключ P-256 в Android
  Keystore; `AuthTokenStore` для токенов.
- Unit-тесты: DPoP proof shape/signature, MockWebServer relay client.

### Auth API client

- `TesseraAuthClient` (OkHttp/Nimbus/org.json): реальные registration/login,
  passkey begin/complete с JSON-ответом для Credential Manager UI, TOTP
  enroll/confirm, recovery-codes, device list/approve/revoke, logout/delete,
  step-up, push token, delayed recovery, lost-passkey/lost-TOTP recovery и
  SMS fallback для lost TOTP (passkey login ticket + registered phone) и lost
  passkey (TOTP first + registered phone); recovery ticket, не login.
  `completePasskeyLogin` возвращает `suggestedSignalDeviceId`; app использует
  его при создании нового device, чтобы не занять signal id существующего.
  `getPreKeyBundle`, `resolvePreKeyBundle` (manual pairing по routing id) и
  `uploadPreKeys` работают с публичными prekey-данными; private material не
  покидает `TesseraCore`.
- `AuthTokenStore`: access/refresh шифруются hardware-backed Keystore; refresh
  ротирует пару и сохраняет её. `TesseraAuthClient` реализует
  `AccessTokenProvider` и `RefreshingAccessTokenProvider`, обновляет токен по
  expiry и после 401, с mutex и однократным retry; refresh DPoP proof не
  содержит `ath`. `RelayClient` при 401 один раз обновляет токен через тот же
  provider и переподписывает DPoP с новым `ath`.
- `DeviceRegistrationFactory`: собирает публичный `DeviceRegistrationInput` из
  libsignal prekey bundle и DPoP public JWK; private keys не покидают core.
- `TotpGenerator` (RFC 6238, JCA HMAC-SHA1), `RecoveryCodes` (128-bit,
  10 кодов, Argon2id m=64MiB,t=3,p=1, BouncyCastle 1.79).
- JVM-тесты (всего 63): MockWebServer auth/prekey/relay flow, DPoP/ath, refresh,
  401 retry, 429/409/404, device shape, TOTP vectors, Argon2 PHC,
  server-bundle → libsignal conversion, EnvelopeCodec and ChatTransport.
- Не E2E: Credential Manager/passkey UI, HTTPS/pins, Android asset links и
  реальный backend не проверялись; passkey JSON передаётся в app UI, но
  ceremony на устройстве не запускалась.
  Отчёт: [Auth API evidence](../docs/evidence/2026-12-30-android-auth-client.md).

### Chat core (1:1)

- `EnvelopeCodec` v1: строгий JSON-frame `{v,kind,from,sent_at,signal}` внутри
  opaque ciphertext relay; sender address включает account/device UUID/signal
  device id/routing id. Это **не sealed sender** (`DEV-008`), но relay не
  должен парсить/логировать/хранить sender; получатель сверяет header и
  libsignal identity key с `GET /v1/devices/{uuid}/identity`.
- `ChatTransport`: manual `resolveContact`, первый send через prekey bundle,
  `SignalSessionManager`+libsignal, `sendMessage`/`receive`/ack, idempotent
  история по envelope id, отказ от ack при forged/mismatched sender header,
  safety numbers (`get`/`mark verified`), `replenishPreKeys` (app запускает
  при необходимости раз в сутки).
- `LocalChatHistory` — adapter над SQLCipher `LocalHistory`; duplicate
  redelivery игнорируется по primary key.
- `RelayWakeClient`: DPoP-аутентифицированный WebSocket `/v1/relay/ws` с
  TLS 1.3/pins, reconnect/backoff, только `connected`/`wake`; wake будит pull.
- Text messages fan-out по всем active devices получателя (resolved metadata +
  individual Signal session), self-device text sync через E2EE `SyncFrame` и
  best-effort delivery/read receipts (`ReceiptFrame`). Attachments передаются отдельными Signal
  chunk-сообщениями каждому active recipient device с отдельным key/AAD и
  self-device sync и per-device retry (DEV-020). FCM push client
  реализован отдельно, но не проверен с реальным Firebase; реального server
  round-trip нет.

### Chat UI (1:1)

- `ChatViewModel`/`ChatScreens`: вкладки Chats/Account; добавление контакта по
  routing id/QR scan + локальное имя, свой contact QR; chat list, thread, send,
  safety-number card с QR, key-change warning и mark-verified, refresh; polling
  (20s list / 15s thread) как fallback при недоступном WS wake.
- `LocalContacts`: SQLCipher-таблицы `local_contacts`/`local_blocks`, schema v6;
  `other_devices` JSON хранит active devices получателя; data-preserving v1→v6
  migration; имя/routing id не уходят на сервер.
- `ChatViewModel` использует device identity из server device list и общий
  `TesseraAuthClient` для авторизации/refresh; сообщения читаются из
  SQLCipher retention-окна 7 дней.
- Chat UI покрыт Compose UI test с fake ChatBackend (API37 observed), real backend/E2E
  не проверен; text messages fan-out и self-device text sync; attachments 4 MiB
  с recipient fan-out, self-device attachment sync и per-device retry
  (DEV-020); delivery/read receipts best-effort (DEV-021); нет групп/MLS.
  FCM push client не E2E.
- `ChatViewModel` покрыт JVM-тестами через fake `ChatBackend`
  (refresh/select/add/send/verify/rename/error/reset); real runtime/E2E
  по-прежнему отсутствует.
  Evidence: [chat UI/schema](../docs/evidence/2026-12-30-android-chat-ui.md).

### Push (FCM)

- Server payload is data-only `{"t":"wake"}`; client rejects any other payload.
- `TesseraFirebaseMessagingService.onMessageReceived` enqueues one-time
  expedited `ChatWakeWorker`; the worker opens the existing account/device,
  calls `ChatBackend.receive()` through the process-wide `chatMutex`, stores
  ciphertext-derived messages in SQLCipher and posts a generic local
  notification ("New message"/"N new messages") with no sender/content.
- `onNewToken` and auth Home transitions register the FCM token through
  `/v1/push-tokens` (provider `fcm`); logout deletes it before session clear.
- FCM is initialized manually from public build-time identifiers
  (`FCM_PROJECT_ID`, `FCM_APPLICATION_ID`, `FCM_API_KEY`, `FCM_SENDER_ID`);
  no `google-services.json` or server secret is checked in. Missing values
  disable push while WS/polling continue.
- `SUPPORT_EMAIL` is a public build-time value. When non-empty, the chat menu
  shows **Report abuse**, which opens a prefilled `mailto:` with the contact
  routing id/app version and no automatic message content; empty hides it.
- `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER` is a public build-time value for
  `PlayIntegrityAttestation`; empty/zero returns no token (dev only) and the
  server with attestation enabled rejects that request. The token request uses
  `nonce = base64url(SHA-256(ticket))`; the server checks the ticket-bound
  `requestDetails.nonce`/`requestHash`. No service-account key is shipped in
  the app.
- Android 13+ requests `POST_NOTIFICATIONS`; the notification channel and
  foreground suppression use `ProcessLifecycleOwner`.
- WorkManager retries failures with exponential backoff. FCM best-effort/Doze
  limits are documented in `DEV-005`; real Firebase delivery and worker
  runtime are not yet E2E-verified. Evidence:
  [FCM push client](../docs/evidence/2026-12-30-android-fcm.md).

### Retention

- `RetentionPolicy` и `LocalHistory.purgeExpired()`: 7 суток для message,
  attachment, chunk, thumbnail, FTS, notification ids; crypto-erase/очистка
  cache; SQLCipher `secure_delete`/vacuum.
- `RetentionWorker` + `RetentionScheduler`: WorkManager periodic (6h) и
  `purgeNow` для launch/foreground/background. ОС может отложить
  background-работу; это ограничение DEV-004.
- Реальные lifecycle-hooks и UI-вызовы purge появятся с app-shell.

## Что НЕ реализовано

- Attachment >4 MiB, thumbnails/AV, APNs, real
  Firebase delivery E2E, receipt fan-out for unknown sender devices, группы/MLS.
- Реальный auth→chat→relay E2E и Android app/UI runtime; chat UI проверен
  Compose UI test с fake ChatBackend (API37 observed), на реальном backend/устройстве
  ещё нет.
- Contact discovery; остаётся только manual pairing по routing id.
- Device attestation/Play Integrity; passkey Credential Manager на реальном
  устройстве; production signing key, Play App Signing и Play Store compliance.
- iOS (отдельный этап).
- Подтверждение на реальном устройстве, StrongBox/TEE, background Doze,
  certificate pinning с реальным MITM, SQLCipher dump.
- Кросс-версионная совместимость libsignal 0.86.5 (Android) и 0.110.0
  (Node reference tests) не проверена end-to-end.

## Структура

```text
android/
  settings.gradle.kts, build.gradle.kts, gradlew*
  core/
    build.gradle.kts
    src/main/kotlin/com/tessera/core/
      TesseraCore.kt
      signal/       libsignal stores, session manager, safety numbers
      storage/      SQLCipher, Keystore AES/HardwareKeyVault
      attachment/   AES-GCM chunk encryption
      auth/         DPoP, Keystore P-256, token store, prekey directory
      relay/        OkHttp TLS/pinning client
      chat/         EnvelopeCodec, ChatTransport, ChatHistory adapter
      contacts/     encrypted local contact book
      retention/    purge policy, LocalHistory, WorkManager
    src/main/res/xml/        backup/network-security rules
    src/main/res/mipmap-*/   launcher icon densities (placeholder brand mark)
    src/test/                74 JVM unit tests
    src/androidTest/         Keystore/SQLCipher device tests
  app/
    src/main/kotlin/com/tessera/app/
      MainActivity, TesseraApp, AuthViewModel, ChatViewModel,
      ChatScreens, PasskeyProvider, AuthGateway, DeviceProvisioner, AppConfig
    src/test/                36 JVM tests (ViewModel/ChatViewModel/WebAuthn/ContactQR/PlayIntegrity/ReportAbuse)
```

## Требования и сборка

- JDK 21, Android SDK 35, Build Tools 35.0.0.
- `local.properties` с `sdk.dir` (не коммитить). В CI используется
  `ANDROID_HOME`/setup-android.
- Минимальный Android: API 29 (Android 10). `compileSdk`/`targetSdk` 35.
- Зависимости: libsignal-android 0.86.5, sqlcipher-android 4.17.0,
  Nimbus JOSE+JWT, OkHttp 4.12, WorkManager 2.10, coroutines,
  BouncyCastle bcprov-jdk18on 1.79 (Argon2id recovery-code hashing);
  app: Compose BOM 2024.12.01 + Material3, Navigation, Credential Manager 1.5.0,
  ZXing core 3.5.3 + zxing-android-embedded 4.3.0 (contact QR scanning).
- `settings.gradle.kts` использует `PREFER_SETTINGS` и только Google Maven +
  Maven Central. Host `~/.gradle/init.gradle` с Aliyun mirror в этом окружении
  зависал на SSL; его репозитории намеренно не наследуются.
- Gradle wrapper: `gradle-8.11.1-bin`.

## Security notes / ограничения

- libsignal AGPL-3.0-only — юридическое решение до распространения
  (`DEV-009`).
- Keystore key **не** требует user authentication в этом core (требование
  hardware-backed, не biometric); политика lock-on-background/UI должна быть
  добавлена в app-shell. Проверить на матрице устройств.
- `IdentityKeyStore.isTrustedIdentity` намеренно возвращает true, чтобы
  libsignal мог обработать и зафиксировать замену; отправка блокируется
  приложением. Любой UI/use-case обязан проверять `isKeyChangePending`.
- Серверный bundle/resolve/upload и конвертация в libsignal реализованы и
  покрыты JVM-тестами; **периодическое пополнение OTK в app и очистка старых
  prekey ещё не реализованы**, а реальный auth→relay round-trip не проверен.
  `createPreKeyBundle` создаёт новый one-time prekey на каждый вызов; сервер
  обязан расходовать его ровно один раз.
- Нет rate limiting/attestation на клиенте и нет UI для предупреждений.
- Unit-тесты используют JVM libsignal; это не заменяет device instrumentation.
- Debug instrumentation APK ~664 MB: libsignal AAR содержит native libs для
  четырёх ABI. App Bundle ABI splits и R8 release настроены; signing hook
  добавлен, но production key/Play App Signing и store submission ещё не
  настроены (`DEV-016`).
