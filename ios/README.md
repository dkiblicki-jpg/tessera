# TesseraCore (iOS)

**Статус: исходники написаны; CI macOS jobs `ios-core-build`/`ios-app-build`
observed green 2027-01-01 (50 core + 7 app tests, 0 failures, Xcode 26.0.1).**
В этом окружении Windows нет Xcode/Swift. Release configuration is now
environment-driven and the archive/TestFlight script is present, but this is
not production-ready: signed app/TestFlight, physical-device App
Attest/Secure Enclave/APNs/associated-domain and device tests are not verified;
an Apple Developer team/account remains external.

CI jobs: `.github/workflows/ci.yml` → `ios-core-build` (macOS 15, Xcode 26.0.1,
iPhone 16 Simulator, `xcodebuild test` для Swift package) и `ios-app-build`
(XcodeGen → `TesseraApp.xcodeproj`, 7 app unit-тестов, unsigned simulator test).
См. [iOS CI evidence](../docs/evidence/2027-01-01-ci-green.md).

Swift Package `TesseraCore` содержит ядро клиента, auth-core, chat/attachment
transport и локальные store. `ios/project.yml` и `ios/TesseraApp/` добавляют
XcodeGen app target и SwiftUI auth/chat/settings UI; production AUTH URL/
pins/associated domain передаются build settings (см.
[docs/runbooks/ios-release.md](../docs/runbooks/ios-release.md)), но signed build
ещё требует Apple team/profile. Будущий/текущий
UI вызывает публичный API `TesseraSession`, `TesseraClient`,
`TesseraAuthClient`, `ChatTransport`.

## Зависимости и версии

| Зависимость | Версия | Product | Лицензия | Назначение |
|---|---|---|---|---|
| [signalapp/libsignal](https://github.com/signalapp/libsignal) | exact `0.110.0` | **`LibSignalClient`** (не `SignalClient`) | AGPL-3.0-only | Signal Protocol, PQXDH, Double Ratchet, safety numbers |
| libsignal prebuilt FFI | `v0.110.0` XCFramework | binary target `LibSignalFfi` | AGPL-3.0-only | Rust FFI |
| [sqlcipher/SQLCipher.swift](https://github.com/sqlcipher/SQLCipher.swift) | exact `4.22.0` | `SQLCipher` | BSD-style | SQLCipher 4.x для Swift Package Manager |
| [P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) | revision `f57e61e19229e23c4445b85494dbf7c07de721cb` | `argon2` | Apache-2.0/CC0 | reference C Argon2id для recovery-code hashes; no custom implementation |

`Package.swift` подключает `LibSignalFfi` с URL
`https://build-artifacts.signal.org/libraries/libsignal-client-ios-build-v0.110.0.xcframework.zip`
и checksum `95ffe7dade92a6859e82f242765b682f388f40a37785d009bf98f31600ba66c8`
(asset `libsignal-client-ios-build-v0.110.0.xcframework.zip.sha256` релиза
v0.110.0). Версия Swift-пакета и XCFramework обязана совпадать, иначе линковка
упадёт на `signal_ffi_version_*`.

Официальный пакет libsignal сейчас требует `swift-tools-version: 6.0`, но его
исходники v0.110.0 используют Swift 6.2 trailing-comma синтаксис в списках
аргументов; Xcode 16.4/Swift 6.1 его ещё не компилирует, нужен Xcode 26+
(Swift 6.2). Корневой `Package.swift` TesseraCore объявляет tools 5.9 и iOS 15,
разрешение зависимостей выполняется выбранным toolchain.

SQLCipher.swift README требует в consuming target включить
`SQLITE_HAS_CODEC=1` (Swift preprocessor) / `-DSQLITE_HAS_CODEC` (C flags).
TesseraCore использует SQLCipher C API и `PRAGMA key`; после открытия проверяется
`PRAGMA cipher_version`, поэтому сборка без codec должна упасть, а не записать
plaintext SQLite. Пока это не проверено.

## Структура

```
ios/
├── Package.swift
├── project.yml                         XcodeGen app + unit-test target (unsigned CI)
├── README.md
├── TesseraApp/
│   ├── Assets.xcassets/AppIcon.appiconset  placeholder app icon sizes
│   ├── AddContactView.swift            manual routing id + QR scan/my QR
│   ├── AppConfig.swift                 AUTH URL/two SPKI pins/device name/support email from Info.plist
│   ├── AppDelegate.swift               APNs device-token forwarding
│   ├── AppModel.swift                  session/push/wake/chat state
│   ├── AuthView.swift                  SMS/passkey/TOTP/recovery + login
│   ├── ChatListView.swift              conversations/contacts/new contact
│   ├── ChatView.swift                  text/attachments + rename/delete chat/remove contact
│   ├── DeleteAccountSheet.swift        step-up account deletion
│   ├── PendingApprovalView.swift       new-device approval gate
│   ├── QRScannerView.swift             AVFoundation QR scanner
│   ├── RecoveryModel.swift             lost passkey/TOTP/full 72h recovery logic
│   ├── RecoveryView.swift              recovery UI
│   ├── ResetTotpSheet.swift            step-up TOTP reset UI
│   ├── RotateRecoveryCodesSheet.swift  step-up recovery-code rotation UI
│   ├── SafetyNumberView.swift          safety number/QR + local verification
│   ├── SettingsView.swift              devices/approve/revoke/recovery cancel/sign out
│   ├── AddPasskeySheet.swift           backup passkey via step-up + PasskeyCeremony
│   ├── RemovePasskeySheet.swift        remove a passkey after step-up
│   ├── ReportAbuse.swift               prefilled support mailto (no automatic content)
│   ├── StepUpSheet.swift               passkey+TOTP step-up for device actions
│   ├── PrivacyInfo.xcprivacy           tracking/required-reason manifest
│   └── TesseraApp.swift                SwiftUI app entry
├── TesseraAppTests/
│   ├── AppConfigTests.swift            URL/pins/device-name validation
│   ├── ContactQRTests.swift            contact payload/parse/manual input
│   └── ReportAbuseTests.swift          report mailto without automatic content
├── Sources/TesseraCore/
│   ├── CoreTypes.swift                 base64url/hex/errors
│   ├── KeychainStore.swift             device-only Keychain
│   ├── SecureEnclaveKeyVault.swift     SE P-256 ECDH + HKDF + AES-GCM DEK wrap
│   ├── DPoP.swift                      ES256 DPoP key/proof
│   ├── AppAttestProvider.swift         one-shot Apple App Attest provider
│   ├── TokenStore.swift                access/refresh token Keychain storage
│   ├── AuthModels.swift                auth DTOs/token-store/device protocols
│   ├── AuthClient.swift                SMS/passkey/TOTP/login/device/step-up client
│   ├── PasskeyCeremony.swift           ASAuthorization passkey ceremony + response JSON
│   ├── PushNotificationCoordinator.swift APNs permission/registration/delegate
│   ├── DeviceRegistration.swift        public iOS libsignal device registration
│   ├── Base32.swift                    RFC 4648 Base32
│   ├── TotpGenerator.swift             RFC 6238 TOTP (CryptoKit HMAC-SHA1)
│   ├── RecoveryCodes.swift             10 recovery codes + Argon2id hashes
│   ├── Argon2id.swift                  wrapper over pinned reference C Argon2
│   ├── PinnedURLSession.swift          TLS 1.3 + two SPKI pins + no redirects
│   ├── RelayClient.swift               URLSession relay upload/pull/ack
│   ├── RelayWakeClient.swift           DPoP WebSocket wake + reconnect/backoff
│   ├── AttachmentCipher.swift          256 KiB AES-GCM chunks + SHA-256
│   ├── Retention.swift                 7-day policy + local message model
│   ├── RetentionCoordinator.swift      purge + notifications + BGTask
│   ├── LocalHistory.swift              SQLCipher message history/purge/conversations
│   ├── LocalContacts.swift             local-only manual contacts (QR routing id)
│   ├── LocalAttachmentStore.swift      encrypted blobs/thumbnails/cache
│   ├── SQLCipherDatabase.swift         thin SQLCipher wrapper
│   ├── KeyValueStorage.swift           KeyValueStorage + SQLCipher KV
│   ├── SignalStore.swift               libsignal store protocols
│   ├── SignalSessionManager.swift      bundle/encrypt/decrypt/safety numbers
│   ├── ChatTransport.swift             text/self-sync/receipts over relay/libsignal
│   ├── AttachmentFrame.swift           attachment chunk wire codec
│   ├── TesseraClient.swift             composition root
│   └── TesseraSession.swift            app bootstrap/reopen/chat session
└── Tests/TesseraCoreTests/
    ├── TestSupport.swift
    ├── AttachmentCipherTests.swift
    ├── DPoPTests.swift
    ├── PinningTests.swift
    ├── RelayClientTests.swift
    ├── RelayWakeClientTests.swift
    ├── RetentionTests.swift
    ├── LocalStoreTests.swift
    ├── AuthClientTests.swift
    ├── PasskeyCeremonyTests.swift
    ├── PushNotificationCoordinatorTests.swift
    ├── ChatTransportTests.swift
    └── SignalSessionTests.swift
```

## Что реализовано (в исходниках)

### Signal Protocol

- `TesseraSignalStore` реализует `IdentityKeyStore`, `PreKeyStore`,
  `SignedPreKeyStore`, `KyberPreKeyStore`, `SessionStore`, `SenderKeyStore`.
- `SignalSessionManager.generatePreKeyBundle()` создаёт signed prekey,
  Kyber prekey, одноразовый prekey и возвращает `PreKeyBundle`.
- `processPreKeyBundle`, `signalEncrypt`, `signalDecryptPreKey`,
  `signalDecrypt` вызываются через `LibSignalClient`; своих X3DH/PQXDH/DR нет.
- `safetyNumber(with:)` использует `NumericFingerprintGenerator` libsignal.
- Замена identity сохраняется в store; outbound `encrypt` блокируется до
  `verifyKeyChange(for:)`. Старое/новое значение identity можно получить через
  `pendingKeyChange(for:)`.
- `saveIdentity` возвращает `.replacedExisting`; при первом контакте trust-on-first-use
  фиксируется, затем блокируется только смена.

### Auth

- `TesseraAuthClient` — actor-based auth core: SMS start/verify, WebAuthn
  register/login begin/complete, TOTP enroll/confirm, recovery-code enrollment,
  complete registration, TOTP login/new-device flow, device list/approve/revoke,
  step-up, recovery-code rotation, TOTP reset, logout and account deletion.
- Recovery flows: `startRecovery` (two recovery codes + delayed request),
  lost-passkey via TOTP+recovery code, lost-TOTP via passkey login ticket+
  recovery code, SMS fallbacks, `claimRecovery`, `cancelRecovery` and
  `listRecoveryRequests`.
- `PasskeyCeremony` runs the system `ASAuthorization` registration/assertion
  with the server's WebAuthn options and returns the standard JSON response;
  the UI supplies the window anchor. `PasskeyResponseBuilder` is pure/tested.
- `TesseraAuthClient` conforms to `RelayTokenProvider` and refreshes access
  tokens via `/v1/auth/token/refresh` with a refresh-token proof (no `ath`).
  Refresh calls are coalesced; reuse detection remains server-side.
- `SignalDeviceRegistrationProvider` builds the public iOS device registration
  from the real libsignal store; `AppAttestProvider.token(for: ticket)` supplies
  the one-shot attestation (challenge = auth ticket).
- `TotpGenerator` (CryptoKit HMAC-SHA1), `RecoveryCodes` (10 codes) and
  `Argon2id` (pinned reference C argon2, m=64 MiB, t=3, p=1) generate TOTP and
  recovery enrollment material locally. Only hashes are sent.
- Push token: `registerPushToken(provider: "apns", token:)` and
  `deletePushToken()` call the authenticated push-token endpoints.
- `TesseraPushCoordinator`: requests notification permission, calls
  `registerForRemoteNotifications`, converts the APNs device token to hex and
  uploads it, handles unregister/delete, presents generic foreground alerts and
  treats a notification tap as a pull trigger. It is a
  `UNUserNotificationCenterDelegate`; the app target forwards the
  `UIApplicationDelegate` device-token callbacks.
- Not in this layer: SwiftUI screens, system-sheet UI integration,
  associated-domain entitlement, recovery UI. The XcodeGen app target and
  screens live in `ios/TesseraApp/`.

### Chat (1:1 text)

- `ChatTransport` implements the same client envelope/Sync/Receipt wire frames
  as Android. It supports recipient-device fan-out, self-device sync and
  delivery/read receipts.
- `EnvelopeCodec`, `SyncCodec`, `ReceiptCodec` are strict versioned codecs
  matching the Android implementation.
- Attachments: `AttachmentCodec` handles Android-compatible
  `__TESSERA_ATTACHMENT_V1__` chunk frames. `ChatTransport.receive` persists
  message metadata, `LocalAttachment`, encrypted chunk and validates recipient/
  sync sender, acking after persistence. `sendAttachment` encrypts per target
  with its own file key/AAD, fans out to recipient devices and self devices,
  persists per-device copies, and `retryAttachment` re-sends every copy. UI and
  thumbnails/AV remain absent.
- `TesseraAuthClient` is the `PreKeyDirectory`; `RelayClient` is the
  `RelayEnvelopeTransport`.
- `TesseraClient.makeChat(localAccountId:current:)` wires transport once the
  authenticated device list identifies the current device.
- Sender headers are authenticated against the directory and the stored
  Signal identity; mismatches are not acked. Failed envelopes remain on the
  relay for retry.
- Not in this layer: attachments, group/MLS transport, chat UI.

### Contacts and conversation list

- `LocalContacts` — локальная SQLCipher-книга контактов только для ручного
  добавления по opaque routing id/QR. Хранит display name и `other_devices`;
  номера/raw address book не читаются и не загружаются (DEV-002).
- `LocalHistory.conversations(now:)` возвращает последнее неистёкшее сообщение
  на диалог (body/direction/status/received_at/message id), отсортированное по
  последнему сообщению.
- `TesseraClient.contacts` доступен приложению; `LocalContact.toPeer()` даёт
  `ChatPeer` для чата.

### Secure local storage

- SQLCipher DB с 256-bit DEK. DEK создаётся случайно и оборачивается:
  Secure Enclave P-256 KeyAgreement → ephemeral P-256 ECDH → HKDF-SHA256 →
  AES-256-GCM. В Keychain лежат только SE key `dataRepresentation` и wrapped DEK.
- Если Secure Enclave недоступен, `SecureEnclaveKeyVault` бросает
  `secureEnclaveUnavailable`; software-only fallback для DB отсутствует.
- Keychain items: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `synchronizable=false`,
  Data Protection Keychain. Значения не логируются.
- DB и blob-файлы/каталоги исключены из iCloud/iTunes backup; используется
  Complete File Protection. Это может ограничивать фоновую работу при
  заблокированном устройстве.
- SQLCipher key применяется через `PRAGMA key` (hex) и проверяется
  `PRAGMA cipher_version`; SQLCipher открывается в WAL с `secure_delete`.

### DPoP и relay

- DPoP P-256 signing key в Secure Enclave, если он доступен; иначе — P-256 key в
  device-only Keychain. Fallback явно выбирается при создании и не смешивается с
  SE-ключом.
- Proof: JWS ES256, в header встроен публичный JWK, payload содержит
  `htm`, `htu` (без query/fragment), `iat`, `jti`, `ath` для access token.
  Подпись — raw R||S 64 байта.
- `RelayClient` на URLSession: HTTPS-only, upload/pull/ack, base64url ciphertext,
  UUID envelope id (idempotency), DPoP header, no logging.
- `RelayWakeClient`: best-effort DPoP WebSocket `wss://.../v1/relay/ws`, only
  `connected`/`wake` messages, reconnect with backoff 1..60s, fresh token/DPoP
  proof each attempt. `makeWakeClient(onWake:)` wires the same pinned session,
  DPoP key and refresh-capable token provider. Wake is a pull trigger, not a
  delivery guarantee.
- `RelayURLSessionFactory`: TLS min/max 1.3, два SPKI SHA-256 pin, ephemeral
  session, no cache/cookies, redirects отменяются. Pinning поддерживает ECDSA
  P-256 leaf и fail-closed для другого типа ключа.
- Токены: access/refresh в Keychain. Автоматический refresh НЕ реализован;
  истёкший access token даёт `unauthenticated`.

### Вложения и retention

- `AttachmentCipher`: AES-256-GCM чанками 256 KiB, chunk = version || nonce ||
  ciphertext+tag. AAD — Android/spec binary layout
  `"tessera.attachment.v1" || u32(fileId.len) || fileId || u32(owner.len) ||
  owner || u32(chunkCount) || u32(index)` (owner = recipient device UUID
  UTF-8); SHA-256 и key находятся в `AttachmentManifest`, который должен
  передаваться только внутри E2EE.
- `RetentionPolicy`: ровно 7 суток, больше 7 запрещено.
- `LocalHistory`: SQLCipher-таблица сообщений, фильтрация по `expires_at`,
  purge с возвратом id для удаления уведомлений.
- `LocalAttachmentStore`: encrypted blobs/thumbnails/cache на диске, purge по
  сроку, удаление всех файлов.
- `RetentionCoordinator`: purge сообщений/файлов + удаление delivered/pending
  notifications по message id.
- `RetentionBackgroundTasks`: `BGAppRefreshTask` registration/scheduling как
  best-effort; iOS может не выполнить задачу.

### App bootstrap

- `TesseraSession` opens `TesseraClient` with a placeholder Signal address
  before account registration.
- `finishAuthentication()`/`resume()` read the JWT subject and current device,
  then reopen the same SQLCipher/Signal store under the authenticated account id
  and the actual Signal device id.
- `currentDevice()` and `makeChat()` expose the active device/transport;
  `signOut()` revokes/logs out and clears the session.
- Keychain token storage survives the reopen; the old client is released.
- The XcodeGen SwiftUI app target is `ios/TesseraApp/`; it is compiled but not
  signed or device-tested in this environment.

### SwiftUI app target

- `ios/project.yml` (XcodeGen) builds `TesseraApp` from `ios/TesseraApp/` and
  links the local `TesseraCore` package.
- `TesseraApp` screens: auth (SMS → passkey → TOTP → recovery codes; passkey
  login + TOTP), recovery (lost passkey via TOTP+recovery code or SMS; lost
  TOTP via passkey+recovery code or SMS; 72h full recovery with two codes;
  trusted-device cancel in settings; the 72h request id/claim secret/not_before
  persist in Keychain across app restarts), conversations/contacts/new chat,
  add contact by routing id or QR (and own contact QR), chat
  text/attachment send, local contact rename, local chat deletion, contact
  removal, local block/unblock, support-email report link and safety number from the chat menu, per-chat safety number display/QR and local
  verification (also accepts a pending identity-key change after verification),
  settings (devices, rename, approve pending/revoke with passkey+TOTP step-up,
  revoke all other devices, add backup passkey, list/remove/rename passkeys, rotate recovery codes, reset
  authenticator (TOTP), clear retained chat history, account deletion with
  local wipe, sign out which wipes local data), and a
  pending-device gate that blocks
  chat until approval.
- `AppModel` wires `TesseraSession`, APNs coordinator, WebSocket wake and chat;
  `AppDelegate` forwards APNs device-token callbacks; `ChatView` receives on
  appear and after notification/wake.
- Production prerequisites not in the tree: AUTH base URL and two SPKI pins in
  `Info.plist`, optional `TesseraSupportEmail` (enables the Report abuse mailto),
  associated-domain entitlement matching `rpId`, App Attest
  entitlement, signing profile/team, APNs key and App Store metadata.
- CI `ios-app-build` generates the Xcode project, builds and runs 7 app unit
  tests on the unsigned simulator; result is unobserved. No UI test, no device
  run, no TestFlight/signing.

### Safety numbers

- `ChatView` toolbar → `SafetyNumberView`.
- `SignalSessionManager.safetyNumber` (libsignal NumericFingerprint) supplies the
  displayable number and scannable Data; the app renders a QR locally.
- `LocalContacts` persists the verified safety number and timestamp locally;
  it is never uploaded and is compared with the current number on each view.
- A pending remote identity-key change is shown; after out-of-band comparison
  the user can accept it with `SignalSessionManager.verifyKeyChange`, which
  marks the new identity and leaves the safety number unverified until the user
  verifies it again.
- The safety-number QR is display-only; there is no scanner for safety numbers.
  The contact QR scanner only reads opaque routing ids (no phone numbers).

### Account deletion

- `SettingsView` Danger zone → `DeleteAccountSheet`.
- Step-up action `account.delete` requires passkey assertion + TOTP.
- `TesseraAuthClient.deleteAccount` clears auth tokens; `TesseraSession`
  releases the client and calls `TesseraClient.wipeLocalData`:
  - messages and attachment metadata/chunks/copies;
  - contacts;
  - local encrypted blob files;
  - SQLCipher Signal identity/prekey/session/sender-key KV.
- The SQLCipher file and SE-wrapped DEK remain in place (empty after wipe); DPoP
  device key and Keychain service metadata are not removed.
- Expired-message purge now also removes attachment metadata rows, not only
  message rows.

### Публичный API

`TesseraClient` — composition root для SwiftUI-слоя:
`state`, `signal`, `relay`, `auth`, `history`, `contacts`, `attachments`,
`retention`, `backgroundTasks`. `TesseraClient.open(...)` открывает SQLCipher DB
с SE-wrapped DEK, создаёт `SQLCipherKeyValueStorage`, `TesseraSignalStore`,
`LocalHistory`, `LocalContacts`, `LocalAttachmentStore`, pinned URLSession,
`TesseraAuthClient` и `RelayClient`. Caller передаёт `DPoPKey`,
`AttestationProvider` (обычно `AppleAppAttestProvider`) и `ProtocolAddress`.
Auth core, passkey ceremony, APNs coordinator, text/attachment ChatTransport,
`TesseraSession` и SwiftUI app target в репозитории есть; signed app,
associated-domain entitlement и device-тесты — нет.
`AppleAppAttestProvider` реализует `AttestationProvider` (свежий App Attest key
на flow, challenge = auth ticket, JSON `{keyId, attestation}`) и вызывается
`TesseraAuthClient` при registration/login. `TesseraClient.makeChat` собирает
`ChatTransport` после получения current device.

## Тесты (написаны, НЕ запущены)

- `AttachmentCipherTests`: 0/1/256 KiB границы, roundtrip, tamper chunk, AAD
  fileID/recipient, tamper manifest key, Node.js AES-256-GCM cross-platform
  vector (same binary AAD as Android/spec).
- `DPoPTests`: структура JWS, `ath`, verification подписи, P-256 key size.
- `PinningTests`: SPKI DER prefix для P-256, отказ неподдерживаемого ключа,
  требование двух pins.
- `RetentionTests`: 7-day boundary.
- `SignalSessionTests`: реальный libsignal roundtrip через in-memory
  KeyValueStorage, safety numbers, key change → send blocked → verify.
- `RelayClientTests`: `URLProtocol` stub, DPoP headers, JSON/body/base64url,
  pull/ack, отказ HTTP.
- `RelayWakeClientTests`: connected/wake/unknown/malformed frame parsing; no
  content fields accepted.
- `PushNotificationCoordinatorTests`: APNs device-token hex encoding.
- `LocalStoreTests`: SQLCipher local contacts upsert/list/remove/removeAll,
  latest non-expired conversation summaries, safety-number verification
  persistence across upsert, purgeAll attachment metadata + blob removal, and
  SQLCipher-backed Signal store wipeAll.
- `AuthClientTests`: SMS start, complete registration with App Attest/device
  payload, expired-token refresh with DPoP-only proof, DPoP-authenticated
  device list, push-token register/delete, recovery start/claim/list;
  `AuthCryptoTests`: RFC 6238 TOTP
  vector, Base32, Argon2id reference hash/verify, 10 recovery codes/hashes.
- `PasskeyCeremonyTests`: registration/assertion response JSON shape and
  WebAuthn options parsing (rp/challenge/user/credential descriptors,
  user-verification/attestation mapping, malformed input).
- `ChatTransportTests`: real libsignal prekey handshake, strict envelope
  encode/decode, text send, sender identity check, attachment send/fan-out/
  receive/persist/ack and decrypt through an in-memory relay/directory/history.

Тесты используют настоящие ephemeral P-256/libsignal операции. Секретов и
захардкоженных ключей нет. Тесты не запускались, поэтому возможны ошибки
компиляции/API.

## Команды на macOS

Требуется Xcode 26+ (Swift 6.2 toolchain) и iOS 15+ simulator/device.

```bash
cd ios
xcodebuild -scheme TesseraCore \
  -destination 'platform=iOS Simulator,name=iPhone 16' \
  test
```

Сборка только:

```bash
cd ios
xcodebuild -scheme TesseraCore \
  -destination 'generic/platform=iOS Simulator' \
  build
```

App target (unsigned simulator build):

```bash
cd ios
brew install xcodegen
xcodegen generate
xcodebuild -project TesseraApp.xcodeproj -scheme TesseraApp \
  -destination 'platform=iOS Simulator,name=iPhone 16' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO build
```

`swift test` на macOS не является основной проверкой: libsignal FFI XCFramework
нацелен на iOS; используйте Xcode simulator destination. Проверка на реальном
устройстве нужна для Secure Enclave/Keychain/SQLCipher/App Attest/passkey.

Перед сборкой убедитесь, что Swift Package resolution получил обе зависимости и
что host target при необходимости задаёт `SQLITE_HAS_CODEC=1` /
`-DSQLITE_HAS_CODEC`.

## Что НЕ проверено

- Компиляция и линковка `TesseraCore` и тестов на Xcode 26.0.1 (Swift 6.2).
- Совместимость именно libsignal `0.110.0` Swift API с `LibSignalFfi`
  XCFramework (checksum совпадает с release asset, но сборка не выполнялась).
- SQLCipher Swift Package integration, `PRAGMA cipher_version`, WAL/secure_delete
  и `SQLITE_HAS_CODEC` в host app.
- Secure Enclave P-256 KeyAgreement/Signing, Keychain `dataRepresentation`,
  File Protection и excluded-from-backup на устройстве.
- URLSession TLS 1.3 + SPKI pinning с реальным сертификатом (поддерживается
  только ECDSA P-256 leaf). `URLProtocol`-тесты не проверяют pinning.
- BGTask registration/scheduling, уведомления и retention при terminated app.
- Contact discovery отсутствует (DEV-002): только ручной routing id/QR; список
  контактов/диалогов не проверен в UI и не имеет safety-number verify flow.
- SQLCipher/FTS/attach key rotation, миграции схемы и multi-process доступ.
- Совместимость с Android `:core`/Node libsignal версиями и живым relay.
- Никакие внешние security/privacy/pentest проверки не выполнялись.

## Ограничения и незавершённое

- **UI/приложение:** SwiftUI auth/chat/settings/recovery/approval UI в
  `TesseraApp` есть; UI-тесты и device-проверка отсутствуют; контактный
  QR-сканер реализован, safety-number QR только отображается.
- **Chat:** `ChatTransport` — text/self-sync/receipts и attachment
  send/receive с per-device copies/retry; SwiftUI chat UI в `TesseraApp` есть,
  но thumbnails/AV, group/MLS transport и UI runtime E2E отсутствуют.
- **Auth:** `TesseraAuthClient` реализует registration/login passkey/TOTP,
  recovery-code enrollment, device list/approve/revoke, step-up, logout и
  account deletion, `PasskeyCeremony`; SwiftUI auth/recovery UI в `TesseraApp`
  есть; associated-domain entitlement/provisioning и signed app отсутствуют.
  Auth core компилируется и проходит unit-тесты в macOS CI (50 core tests,
  observed 2027-01-01); signed app/device auth не подтверждены.
- **Push:** `TesseraPushCoordinator` реализует permission/registration/token/
  delegate; AppDelegate forwarding в `TesseraApp` есть; real APNs entitlements
  и credentials/device tests отсутствуют. FCM на iOS не используется.
  `RelayWakeClient` реализован, но app lifecycle/foreground-background
  интеграция и signed app не проверены.
- **Refresh:** `TesseraAuthClient` выполняет rotation/refresh; прямой
  `KeychainTokenStore.accessToken()` по-прежнему не обновляет истёкший token.
- **Prekey lifecycle:** signed/Kyber prekeys используют фиксированные id 1;
  `ChatTransport.replenishPreKeys` умеет загрузить новую one-time prekey, но
  автоматического пополнения/учёта в UI нет.
  Нет загрузки/ротации через сервер.
- **Multi-device/MLS:** нет multi-device session management, MLS/groups,
  sender-key distribution (только store protocol).
- **Background:** BGTask — best-effort; при force-quit/offline purge может
  задержаться. Keychain/SE действуют только на этом устройстве; recovery при
  потере устройства нет.
- **Secure Enclave:** SE не предоставляет X25519; ключи Signal Protocol
  генерируются libsignal в памяти и лежат в SQLCipher, а не в SE. SE защищает
  DEK и (на поддерживаемом устройстве) DPoP signing key; это не HSM для всех
  ключей. Software DPoP fallback хранит P-256 key в Keychain.
- **SQLCipher:** key derivation/rotation не реализованы; нет проверки, что все
  DB/journal/WAL файлы остаются in device-only protection и backup exclusion
  на всех путях.
- **TLS:** pinning fail-closed только для ECDSA P-256 leaf; RSA/P-384/other
  сертификаты не поддержаны. Pins и base URL должен выдавать проверенный
  provisioning-канал; в пакете их значения нет.
- **DR/one-time prekeys:** клиентский UI и policy для safety-number изменения
  не реализованы; блокировка отправки есть на уровне core.
- **Attachment manifest:** `AttachmentCipher`/`AttachmentManifest` совместимы с
  Android/spec AAD и chunk layout; `AttachmentCodec` и attachment
  send/receive, per-device copies/retry в `ChatTransport`/SQLCipher
  реализованы. Thumbnails/AV, UI и atomic/resume-отправка не реализованы.
- **Retention:** 7-day policy применяется к локальной истории; серверный TTL
  независим и должен совпадать по контракту relay. Нет серверной/локальной
  forensic-очистки.
- **Group chat, backups, server search, web history, iCloud backup:** намеренно
  отсутствуют.
- **Лицензия:** libsignal AGPL-3.0-only; перед распространением приложения
  нужна юридическая проверка AGPL obligations для App Store/исходников.
- **Production-ready:** нет. Нужны Xcode build, device tests, THREATMODEL/
  crypto review, privacy review, pentest, packet capture, App Store review.

## Лицензии

- libsignal: AGPL-3.0-only (см. upstream LICENSE).
- SQLCipher.swift / SQLCipher: BSD-style (см. upstream LICENSE.md).
- phc-winner-argon2: dual Apache-2.0/CC0 (см. upstream LICENSE).
