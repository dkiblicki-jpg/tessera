# 10. План тестирования и приёмки

Цель: доказать, что сервер не хранит и не читает переписку, что TTL/удаление
работают, а auth/transport/mobile соответствуют требованиям. Тесты делятся на
обязательные (блокируют релиз) и доказательные (артефакты для security/privacy
review).

## 10.1 Текущие подтверждённые результаты (2027-01-01)

`pnpm typecheck`, `pnpm test`, `pnpm build` — успешно. 19 test files / 108 tests
passed; 2 optional live PostgreSQL tests (wake bus, two-instance relay) are
skipped without `TEST_DATABASE_URL` (21 files / 110 tests including live).
One-shot attestation replay cache `attestation_replays` (hash-only, 10 min)
and Play Integrity challenge binding (ticket → nonce) are covered by identity
and attestation tests ([replay evidence](evidence/2026-12-31-attestation-replay.md),
[challenge binding evidence](evidence/2026-12-31-play-integrity-challenge-binding.md));
device rename/passkey HTTP routes are covered by
[HTTP route evidence](evidence/2026-12-31-http-device-passkey-routes.md). Local
KMS field/HMAC/JWT adapters are covered by `test/local-kms.test.ts`; invite-only onboarding is covered by `test/invite-onboarding.test.ts` and the HTTP invite route test.
Android `:core` unit tests: 84 tests в 11 файлах, 0 failures (attachment crypto/transport/per-device retry/recipient fan-out/self-sync, multi-device fan-out/self-sync, delivery/read receipts, attestation token client, DPoP,
AuthApi/device registration, prekey/resolve/upload/device identity, SMS
lost-TOTP fallback client, TOTP/Argon2,
relay + 401 token refresh, retention, libsignal session store/server-bundle
conversion, EnvelopeCodec, ChatTransport send/receive/reply + forged header
rejection, safety-number match/verify and DPoP WebSocket wake over pinned TLS);
`assembleDebug` успешен.
Android `:app` (auth/account + 1:1 chat UI + contact QR add/my QR + attachments/FCM push client): **38
JVM tests, 0 failures** ([contact QR evidence](evidence/2026-12-31-android-contact-qr.md),
[safety-number QR evidence](evidence/2026-12-31-android-safety-number-qr.md),
[full 72h recovery evidence](evidence/2026-12-31-android-full-recovery.md),
[recovery-code rotation evidence](evidence/2026-12-31-recovery-code-rotation.md),
[contact rename evidence](evidence/2026-12-31-contact-rename.md),
[local chat deletion evidence](evidence/2026-12-31-local-chat-deletion.md),
[contact removal evidence](evidence/2026-12-31-contact-removal.md),
[TOTP reset evidence](evidence/2026-12-31-totp-reset.md),
[local block evidence](evidence/2026-12-31-local-block.md),
[Play Integrity challenge binding evidence](evidence/2026-12-31-play-integrity-challenge-binding.md),
[clear history evidence](evidence/2026-12-31-clear-history.md),
[device rename evidence](evidence/2026-12-31-device-rename.md),
[backup passkey evidence](evidence/2026-12-31-backup-passkey.md),
[passkey management evidence](evidence/2026-12-31-passkey-management.md),
[passkey labels evidence](evidence/2026-12-31-passkey-labels.md),
[support-email report evidence](evidence/2026-12-31-report-abuse-channel.md),
[Android recovery cancel evidence](evidence/2026-12-31-android-recovery-cancel.md)) (auth ViewModel initialization/fail-closed, passkey login
device-id suggestion, SMS lost-TOTP and lost-passkey recovery state, push sync
on home/logout, WebAuthn userHandle parsing; ChatViewModel
refresh/select/add/send/verify/rename/error/reset, attachment send/retry and
self-sync peer upsert
against a fake ChatBackend);
`:app:assembleDebug` успешен. App
устанавливался/запускался на API 37 emulator до chat UI; при пустом
AUTH_BASE_URL показывал **Configuration required** и не открывал сеть
(`FLAG_SECURE` делает screenshot чёрным). Chat UI runtime не проверен.
Passkey/Credential Manager, HTTPS pins/backend flow в app не E2E.
Android instrumentation на API 37 emulator: **10 core tests + 1 app Compose UI
test, 0 failures** (включая
`deleteConversationRemovesOnlyThatConversationAndItsDependents`,
`localBlocksPersistAndAreClearedWithContact`, `purgeAll`, schema v8/local_blocks
migration; app `ChatUiInstrumentedTest` с fake `ChatBackend` теперь выполняется
на API 37 после фикса Espresso 3.7.0 и снятия `@SdkSuppress`).
CI job `android-instrumentation` с API 35 запускает `:core` + `:app` и
observed green 2027-01-01: **10 core + 1 Compose UI**, KVM emulator. SQLCipher native-library и
PRAGMA row-set дефекты исправлены по результатам запуска; Keystore tests
fail-closed при недоступном hardware key, физический StrongBox не проверен.
См. [instrumentation evidence](evidence/2026-12-30-android-instrumentation.md),
[Auth API evidence](evidence/2026-12-30-android-auth-client.md),
[app auth UI evidence](evidence/2026-12-30-android-auth-app.md) и
[chat-core transport evidence](evidence/2026-12-30-android-chat-core.md) и
[chat UI/schema evidence](evidence/2026-12-30-android-chat-ui.md),
[SMS fallback evidence](evidence/2026-12-30-sms-fallback.md),
[ChatViewModel evidence](evidence/2026-12-30-chat-viewmodel-tests.md),
[device-status introspection evidence](evidence/2026-12-30-device-status-introspection.md),
[Android FCM push-client evidence](evidence/2026-12-30-android-fcm.md) и
[Android attachments evidence](evidence/2026-12-30-android-attachments.md) и
[Compose UI instrumentation original evidence](evidence/2026-12-30-android-ui-instrumentation.md),
[Compose UI observed on API37](evidence/2026-12-31-android-ui-instrumentation-observed.md),
[multi-device text fan-out evidence](evidence/2026-12-30-android-multi-device-fanout.md),
[delivery/read receipts evidence](evidence/2026-12-30-android-receipts.md),
[relay storage quota evidence](evidence/2026-12-30-relay-storage-quota.md),
[live PostgreSQL wake-bus evidence](evidence/2026-12-30-live-postgres-wake-bus.md),
[live two-instance relay evidence](evidence/2026-12-30-relay-two-instance-live.md),
[edge WAF IaC evidence](evidence/2026-12-30-edge-waf-iac.md),
[device attestation evidence](evidence/2026-12-30-device-attestation.md),
[iOS attachment-cipher alignment](evidence/2026-12-30-ios-attachment-cipher.md),
[iOS passkey ceremony](evidence/2026-12-30-ios-passkey-ceremony.md),
[iOS recovery](evidence/2026-12-30-ios-recovery.md),
[iOS push-token registration](evidence/2026-12-30-ios-push-token.md),
[iOS WebSocket wake](evidence/2026-12-30-ios-websocket-wake.md),
[iOS attachment receive](evidence/2026-12-30-ios-attachment-receive.md),
[iOS attachment send](evidence/2026-12-30-ios-attachment-send.md),
[iOS APNs coordinator](evidence/2026-12-30-ios-apns-coordinator.md),
[iOS local contacts/conversations](evidence/2026-12-30-ios-local-store.md),
[iOS account deletion/local wipe](evidence/2026-12-31-ios-account-deletion.md),
[iOS app unit tests](evidence/2026-12-31-ios-app-tests.md),
[iOS local-store tests](evidence/2026-12-31-ios-local-store-tests.md),
[iOS AuthClient tests](evidence/2026-12-31-ios-auth-client-tests.md).
iOS `TesseraCore` source: 50 тестов написаны (attachment/DPoP/pinning/retention/
libsignal/RelayClient/wake/auth client+recovery+push-token/passkey ceremony/
APNs coordinator/TOTP/Argon2id/chat transport + attachment send/receive + Node
AES-GCM attachment vector; TesseraSession bootstrap/reopen; LocalContacts and
conversation summaries; local block; deleteConversation; recovery rotation/TOTP
reset client) + App Attest provider; iOS app target: **7 app unit
tests** (ContactQR payload/parse/manual input, AppConfig URL/pins/device name);
macOS CI jobs `ios-core-build` (package tests) и `ios-app-build` (XcodeGen
SwiftUI app + app unit tests, unsigned simulator) **observed green 2027-01-01**:
50 core + 7 app tests, 0 failures. На Windows нет Xcode/Swift, поэтому локальная
компиляция невозможна; signed app/TestFlight/physical iOS device tests не
подтверждены.
См. [iOS CI evidence](evidence/2027-01-01-ci-green.md) и
[iOS CI job details](evidence/2026-12-30-ios-ci.md).

| Файл | Что проверяет |
|---|---|
| `server/test/store.test.ts` | TTL/ack, SQL CHECK, отсутствие message-таблиц, отсутствие sender |
| `server/test/relay.test.ts` | upload/pull/ack, DPoP/access token, идемпотентность, cross-device ack, generic wake, wake-bus integration (fake LISTEN/NOTIFY adapter), internal drain, authenticated WebSocket wake, per-device rate limits, device-status revocation introspection, drain closes wake sockets, recovery.reset drain |
| `server/test/e2ee.test.ts` | реальный libsignal roundtrip PQXDH/prekey/Double Ratchet |
| `server/test/identity.test.ts` | SMS→passkey→TOTP→recovery→device, login pending, step-up, approve, refresh, reuse detection, rate limiting, logout, device revoke/revoke-all, account deletion, 2-minute access-token TTL, device identity card (no OTK consumption), prekey bundle/OTK consumption/routing-id resolve, two-code/72h recovery reset/cancel, lost-passkey/lost-TOTP recovery, SMS fallback for lost TOTP (after passkey) and lost passkey (after TOTP), раздельность БД |
| `server/test/identity-http.test.ts` | полный HTTP flow регистрации, устройства с DPoP, refresh, internal service token и device-status active/revoked |
| `server/test/device-status.test.ts` | relay HTTP introspection: service token, 5s cache, revocation propagation, fail-closed |
| `server/test/push.test.ts` | push token decrypt, generic wake, FCM data-only payload, invalid token cleanup, APNs token validation |
| `server/test/aws-kms.test.ts` | KMS adapter: field encryption/AAD, HMAC, JWT ES256, JWKS, DER→JWS |
| `server/test/twilio-sms.test.ts` | Twilio form/auth, отсутствие разбора/логирования тела |
| `server/test/webauthn-smoke.test.ts` | реальные CBOR/DER WebAuthn ответы проходят SimpleWebAuthn |

Android: `android/core/src/test` + `android/app/src/test` (18 файлов, 122
теста). Не подтверждено: Android chat UI runtime/E2E, real server WS wake,
app passkey/HTTP E2E, iOS UI/device tests (simulator CI green), packet capture, pinning на реальном устройстве, background
purge, physical device/StrongBox, MASVS/MASTG, pentest, privacy review,
edge WAF deployment (IaC-модуль есть), load/failover multi-instance relay (two-instance wake проверен),
реальные FCM/APNs credentials и Android FCM token/worker/notification runtime.
Эти пункты остаются обязательными. Relay drain
outbox, push, WebSocket hub и bus-integration с fake bus проверены
unit/integration-тестами; two-instance Postgres wake проверен live; end-to-end
auth→relay/push в сети и load/failover не подтверждены.

## 10.2 Матрица обязательных тестов

| ID | Проверка | Уровень | Критерий приёмки | Артефакт |
|---|---|---|---|---|
| T-01 | Unit domain/validation: E.164, TTL ≤7d, size limits, idempotency | unit | все границы; >7d/oversize/negative reject | отчёт CI |
| T-02 | Relay: upload/pull/ack, no sender storage | integration | ack удаляет; sender отсутствует в БД/API; no plaintext | тест + DB inspect |
| T-03 | TTL server: 7d+1s, sweeper, CHECK | integration/clock | запись удалена; TTL >7d невозможно | тест |
| T-04 | Relay backup/PITR disabled | IaC/cloud audit | backup config false; no snapshots; schema | конфиг + audit |
| T-05 | Server cannot decrypt | integration/crypto | сервер с БД/KMS не может получить plaintext; только client | тест + review |
| T-06 | Packet capture: no plaintext | E2E mobile/network | plaintext messages/files не встречаются в capture; TLS1.3; HTTP нет | pcap/report |
| T-07 | TLS pinning | mobile/MITM | proxy с чужим cert отклоняется; 2 pins; fallback нет | тест/report |
| T-08 | 1:1 libsignal vectors | crypto | upstream conformance; PQXDH/Kyber prekey; ratchet | CI |
| T-09 | Multi-device fan-out | unit + integration/e2e | text/attachment: каждое active устройство получает отдельный envelope; self-device text/attachment sync, attachment recipient fan-out и per-device retry (unit done); delivery/read receipts unit; real multi-device E2E pending | тест/e2e |
| T-10 | Out-of-order/duplicate/replay | crypto/e2e | корректный decrypt; replay reject; duplicates dedup | тест |
| T-11 | Key change warning | e2e/mobile | silent send невозможен; UI block + safety number | manual/e2e |
| T-12 | Attachment encryption/chunks | crypto/e2e | boundary sizes, tamper, reorder, partial-upload primary/per-device retry, recipient fan-out/self-sync (unit); real E2E pending | тест/e2e |
| T-13 | Local encrypted DB | device test | DB file не читается без key; no plaintext in DB dump | device test |
| T-14 | Local 7d purge | device/clock | messages/attachments/thumbs/FTS/notifications удалены | device test/clock |
| T-15 | Backup exclusion | device/OS | backup не содержит DB; allowBackup false; iCloud excluded | device test |
| T-16 | Auth 2FA | integration/e2e | passkey+TOTP обязательны; no bypass; step-up | тест |
| T-17 | New device approval | e2e | pending device не получает envelopes до approve; revoke | тест |
| T-18 | Account enumeration | API/security | одинаковые ответы/тайминги в пределах; rate limit | тест |
| T-19 | Brute force | load/security | TOTP/SMS/passkey attempts ограничены; lockout/backoff | тест |
| T-20 | Recovery | e2e | коды single-use; 2 codes + 72h path; cancel; factor reset; lost passkey/TOTP; audit | тест |
| T-21 | Push generic | integration/payload capture | нет sender/text/attachment; только generic | тест |
| T-22 | Contacts: no raw upload | network/code | v1.0 no endpoint; no permission needed; manual works | тест/review |
| T-23 | PII in logs/crash/analytics | log review | сообщения/телефоны/токены/ключи отсутствуют | отчёт |
| T-24 | Root/jailbreak policy | manual | сигнал/политика работают; no security claim | отчёт |
| T-25 | Recovery from relay DB failure | chaos | envelopes lost by design; client retry; no history loss beyond 7d | отчёт |
| T-26 | Load/soak | perf | p95 доставки/очередь/память в SLO; 7d soak (ускоренные часы) | отчёт |
| T-27 | SAST/DAST/SCA | CI | no critical/high unremediated | отчёт |
| T-28 | MASVS/MASTG/pentest | external | no critical/high; mediums with plan | отчёт |
| T-29 | Privacy review/store readiness | review | labels/Data Safety/account deletion/permissions | чек-лист |
| T-30 | Multi-region/failover | chaos/DR | RPO/RTO account; envelopes no restore; TTL enforced | drill report |

## 10.3 Crypto test details

- Pin libsignal exact artifact/commit; run upstream `cargo test`/npm tests or
  conformance fixtures. Do not reimplement crypto vectors.
- PQXDH check: ensure `KyberPreKey`/ML-KEM prekey is present and used; no
  classical-only fallback. Test bundle signature verification and tampering.
- Verify `IdentityKeyStore.saveIdentity` change detection; test both active
  and archived sessions; ensure no silent auto-trust.
- Fuzz: libsignal message parsers, envelope JSON parser, attachment manifest,
  WebAuthn/JWT parsing. Use cargo-fuzz/libFuzzer for native; OSS-Fuzz for
  dependencies where available; corpus from real (sanitized) messages.
- Property-based: random message lengths (0..max), chunk boundaries, random
  bit flips/tamper, AAD mismatch, wrong recipient; AEAD must reject except
  probabilistic negligible (never in tests).
- Side channels: no secret-dependent logs/error strings; compare auth failures
  timing; TOTP verification constant-time (library).
- Key storage: test that no plaintext DEK/identity key in SharedPreferences,
  Keychain dump, logs, crash; Keystore/SE unavailable => no production flow.

## 10.4 E2E/device тесты

- 2 Android + 1 iOS + optional desktop simulator; accounts A/B.
- Prekey exchange, первый контакт, safety number, verify; key change;
  session reset; multi-device; new-device approval.
- Offline: airplane mode, upload, ack lost/retry, TTL; server restart/HA
  failure (lose envelope by design), sender retry.
- Attachments: 0/1/256K/256K+1/4MiB, 16 chunks, partial upload/network
  loss, storage full; thumbnails not in gallery.
- Lifecycle: kill process, background, reboot, clock +/-; purge; notifications
  cancelled; account delete; logout.
- Permissions: notification denied, contacts denied (v1.1), camera/storage
  denied; app usable.
- Localization/accessibility: TalkBack/VoiceOver, font scale, RTL.
- Screenshot/recents; no content in app switcher; screenshot warning.
- Backup: Android `adb backup`/cloud; iCloud backup — DB excluded.
- Root/jailbreak: policy warning/blocked sensitive ops.
- Attestation: Play Integrity/App Attest success/fail; fail closed only per
  policy, no enumeration.

## 10.5 Network/security testing

- mitmproxy/ZAP with custom CA: pinning fails, no HTTP fallback, no plaintext
  in body/URL/headers/logs.
- TLS scanner: only 1.3; no weak curves/ciphers; HSTS; cert chain; OCSP.
- Packet capture/strings: search message/token/file names; encrypted.
- Auth abuse: credential stuffing-like attempts (passkey/TOTP/SMS), password
  reset enumeration, rate limit, lockout, DPoP replay, refresh reuse, JWT
  tamper, step-up replay, WebAuthn origin/challenge replay.
- Push payload capture: FCM/APNs logs; no content/sender/token in payload.
- Contact discovery v1.1: OPRF/Bloom, no raw, no match leakage; review.
- DAST: API fuzzing, authz, IDOR (routing id/device id), envelope ownership,
  envelope IDOR, TLS/config.
- Privacy: logs/crash/analytics; SDK inventory; permissions; data flow map.

## 10.6 Load/soak/chaos

- Load profile: 10k uploads/s? Set based on product forecast. Measure p95
  upload/pull/ack, DB connection, queue age, sweeper lag, push rate.
- Soak: 7-day-equivalent accelerated (clock) with background push, TTL;
  memory leaks; DB growth/partition drop.
- Chaos: kill relay pod, DB failover, KMS latency/errors, push provider
  outage, network partition; verify SLO/error budget, no plaintext, no
  history restoration.
- Failure modes: backup accidentally enabled → alert/block; TTL sweeper
  stopped → alert; envelope age > threshold; sender ID accidentally persisted
  → release blocker.

## 10.7 Тестовые данные и секреты

- Тесты не используют production keys/accounts. Генерировать эфемерные
  ключи при запуске; никаких закоммиченных private keys.
- Тестовые телефоны — reserved range (например, +99...) или invalid для
  production; SMS provider sandbox. Не отправлять реальные SMS в CI.
- WebAuthn tests: software authenticator с реальной криптографией; не mock
  verification. Для e2e — platform authenticator/simulator.
- Push tests: локальный эмулятор FCM/APNs (не production) + payload
  assertions; не подменять production-путь mock-сервером.
- PII в тестах — синтетическая; не использовать реальные контакты.

## 10.8 Отчёты

- CI artifacts: test results, SAST/SCA/SBOM, license, coverage.
- Security report: findings/severity/status; pentest; MASVS/MASTG.
- Privacy report: data inventory, PIA update, provider list.
- TTL/backup evidence: configs, DB schema, tests.
- Device matrix results/screenshots (sanitized).
- Release readiness checklist подписана Release Manager/Security/Privacy.

## 10.9 Критерии блокировки релиза

- Любой plaintext в сети/сервере/логах/crash.
- Сервер может расшифровать сообщение.
- Envelope остаётся >7d или переживает ack; backup/PITR enabled.
- 2FA bypass/new device without approval/step-up missing on sensitive action.
- Pinning/fallback обходится; TLS <1.3.
- Raw contacts на сервер; permission без объяснения.
- Local history >7d или не удаляется после purge на устройстве (кроме
  документированного iOS background).
- High/critical security finding без remediation/acceptance.
- Отсутствие runbook/on-call/incident plan.
- Неподписанные артефакты/нет SBOM.
- AGPL не решён.
