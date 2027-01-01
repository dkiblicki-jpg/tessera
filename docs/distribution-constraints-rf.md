# Ограничение распространения: Apple Developer Program и Google Play Console недоступны из РФ

> **Pivot 2027-01-01:** сервер теперь ставится у заказчика, поэтому глобальные
> AWS/GCP/Twilio-блокеры к нему больше не относятся. Ограничение Apple/Play
> остаётся ограничением **распространения приложений**; Android — signed APK/
> MDM, iOS — только при наличии Apple-аккаунта у заказчика/вендора. См.
> [self-hosted-architecture.md](self-hosted-architecture.md).

Статус на **2027-01-01**: владелец проекта сообщил, что получить Apple
Developer Program и Google Play Console account из Российской Федерации
невозможно. Это **внешнее ограничение распространения**, а не дефект кода.
Оно меняет план beta: исходный план требовал signed TestFlight и Play Internal
testing. Без этих аккаунтов их выполнить нельзя.

> Это не юридическая консультация. Иностранное юрлицо/партнёрство, санкции,
> экспортный контроль, защита данных и требования магазинов нужно согласовать
> с юристом и комплаенс-специалистом. Не используйте VPN, чужой адрес, чужую
> личность или подставное юрлицо для обхода требований Apple/Google: это
> нарушение правил, риск блокировки аккаунта и потери приложения.

## 0. Решение владельца (2027-01-01)

- Google Cloud/Firebase доступны.
- AWS и Twilio недоступны.
- Android-only internal dogfood без iOS/Play приемлем.
- Легального иностранного юрлица/партнёра для Apple/Play нет.
- Домен: `tesseramsg.com`.

Выбран путь A (Android-only internal dogfood). Путь B недоступен. Путь C
(web) не выбран. Рабочий план:
[android-only-gcp-pilot-plan.md](android-only-gcp-pilot-plan.md).

## 1. Что именно блокировано

### Apple

Без Apple Developer Program недоступны:

- TestFlight и App Store distribution;
- distribution certificate/provisioning profile;
- App Attest (нужен entitlement и подписанное приложение);
- APNs auth key/push entitlement;
- Associated Domains/`webcredentials`;
- полноценные device tests подписанного приложения.

Бесплатный provisioning через Apple ID (если он технически доступен) даёт
ограниченную установку на несколько устройств и короткий срок сертификата, но
не TestFlight, не App Attest/APNs и не внешнюю beta. Это **не** замена Apple
Developer Program.

### Google Play

Без Play Console недоступны:

- Play App Signing и загрузка AAB;
- Internal/closed testing;
- Play Console app link для Play Integrity;
- обычный путь распространения через Play.

Android APK можно подписать и установить напрямую (sideload), без Play
Console. Но текущий сервер требует Play Integrity при регистрации/входе, а
Play Integrity — сервис Google Play/Google Cloud, привязанный к приложению и
Play Console. На сборке вне Play вердикт может быть пустым/непригодным.
Просто «выключить проверку» нельзя: это меняет threat model и не является
production-настройкой.

FCM — отдельный сервис Firebase/Google Cloud. Его доступность надо проверить:
он не равен Play Console, но тоже зависит от Google Cloud/Firebase и
Google-сервисов на устройстве.

### Сервер

`server/src/auth-main.ts` сейчас требует:

- Play Integrity service account и `PLAY_INTEGRITY_PACKAGE_NAME`;
- App Attest `APP_ATTEST_BUNDLE_ID`/`APP_ATTEST_TEAM_ID`;
- реальные Twilio/AWS KMS/Secrets Manager access.

Поэтому без Google/Apple аккаунтов текущий auth нельзя просто запустить
«как есть» в staging: он не стартует без этих значений. Нужно менять
архитектуру attestation/распространения или получать доступы через
легального иностранного партнёра.

## 2. Три легальных пути

| Путь | iOS | Android | Что требуется | Можно ли называть beta |
|---|---|---|---|---|
| A. Android-only private pilot (sideload APK) | Нет | Да, подписанный APK | Замена Play Integrity на Android Key Attestation или явно ограниченный внутренний режим; FCM/self-hosted push; private download; пересмотр threat model | Нет. Это internal dogfood, не полноценная beta |
| B. Иностранное юрлицо/партнёр | Да, TestFlight | Да, Play | Реальное юрлицо/партнёр, D-U-N-S, соглашения, data protection/export control, Apple/Google accounts, signing | Да, после обычных beta gates |
| C. Пауза native mobile / web-клиент | Нет native | Android sideload | Отдельная web-разработка и threat model; WebCrypto, no App Attest/Secure Enclave; не текущий продукт | Нет |

Рекомендация: **A + B параллельно**. Начать Android-only internal dogfood,
если он приемлем и есть доступный backend/FCM; одновременно вести переговоры
о легальном иностранном юрлице/партнёре для iOS и Play. Не тратить время на
попытки получить Apple/Play в обход.

## 3. Путь A: Android-only internal dogfood (подробно)

### 3.1 Сначала зафиксировать scope

- Android-only, 1:1 текст/фото.
- iOS: только simulator CI, без реальных устройств/TestFlight.
- Без Play/Play Integrity/Play App Signing.
- Без групп/contact discovery.
- Только сотрудники/доверенные тестировщики; не публичный релиз.
- В документации явно указать: это не production-ready и не полная beta.

### 3.2 Проверить, что доступно

До кода ответить:

- Google Cloud/Firebase доступны? Если да — FCM можно; Play Integrity всё
  равно упирается в Play Console app link, но FCM остаётся.
- AWS/KMS/Secrets Manager доступны? Если нет — нужен перенос на доступный
  cloud/KMS (Yandex Cloud/VK Cloud/Selectel/свой HSM), это отдельный проект.
- Twilio доступен? Если нет — нужен локальный SMS-провайдер или отказ от SMS
  fallback для pilot с явным риском.
- Есть ли staging-домен и публичный TLS? WebAuthn rpId/associated domains
  требуют реального домена.

### 3.3 Attestation вместо Play Integrity

Нельзя просто удалить проверку в production. Для Android-only pilot нужно
выбрать один из вариантов:

**Вариант 1 (рекомендуемый для продолжения): Android Key Attestation.**

- Android генерирует P-256 key в Android Keystore с server challenge;
- приложение присылает attestation certificate chain;
- сервер проверяет:
  - цепочку до Google Hardware Attestation Root;
  - `attestationChallenge` = одноразовый challenge;
  - package name и подпись APK/signing certificate;
  - `attestationSecurityLevel` (TEE/StrongBox);
  - `verifiedBootState`, `deviceLocked`, `bootloader` (по политике);
  - срок действия и replay;
- challenge/ответ одноразовые, hash-only replay cache;
- поддержать fallback для устройств без hardware-backed attestation (fail-closed
  или ограниченный allowlist).

Ограничения по сравнению с Play Integrity: нет Play licensing/account
verdicts, меньше сигналов о tamper/root/emu, нет автоматического
Google-verdict. Это осознанное снижение anti-abuse; записать как отдельный
risk и не называть production.

**Вариант 2 (только внутренний стенд): явный dev-only режим.**

Если нет времени на Key Attestation, можно временно разрешить регистрацию без
attestation **только для internal dogfood**:

- отдельный `ATTESTATION_MODE=internal` (fail-closed по умолчанию);
- production/staging для внешних пользователей не использует этот режим;
- в UI/документации/логах явная маркировка;
- отдельный deadline и владелец для удаления режима.

Это weaker security; допустимо только как временный внутренний стенд, не как
beta. Лучше сразу делать Key Attestation.

### 3.4 Push

- Если Firebase доступен: FCM data-only wake + WorkManager pull; проверить на
  реальном Android-устройстве с Google Play services.
- Если Google Cloud/Firebase недоступен: FCM нельзя; нужен self-hosted push
  (WebSocket/foreground service/UnifiedPush), который на Android ограничен
  Doze/фоновыми лимитами. Это отдельное решение с UX/батареей/доставкой;
  не обещать «как FCM».
- Не класть контент в push.

### 3.5 Подпись и распространение APK

1. Сгенерировать upload/release key на доверенной машине:
   ```powershell
   keytool -genkeypair -v -keystore upload.jks -alias upload `
     -keyalg RSA -keysize 2048 -validity 10000
   ```
2. Хранить keystore/пароли в secret manager/офлайне; не коммитить.
3. Собирать `:app:assembleRelease`; проверить `apksigner verify`.
4. Хранить APK в private artifact storage; выдавать тестировщикам по списку.
5. Для каждого APK: SHA-256, versionCode, changelog, минимальная версия.
6. Обновление — ручная установка; нет Play auto-update. MVP-обновления должны
   быть совместимы с data/schema.
7. Не выдавать публичную ссылку и не притворяться Play-релизом.

### 3.6 Staging backend

- Развернуть auth/relay/push на доступном cloud;
- account DB backup/PITR/final snapshot; relay DB backup off;
- KMS/Secrets Manager; TLS/domain; `/internal/*` private;
- auth на staging с Android Key Attestation (или internal mode);
- FCM/Twilio по доступности;
- отдельные staging-аккаунты и тестовые устройства;
- никаких production keys.

### 3.7 Проверки pilot

- регистрация, new-device approval, passkey/TOTP;
- 1:1 текст, вложение, receipt;
- push/wake, background/Doze;
- recovery/72h/cancel;
- device revoke/logout/account delete/local wipe;
- TTL, purge, SQLCipher at rest;
- отсутствие plaintext/секретов в БД/логах;
- отсутствие доступа к `/internal/*` извне;
- crash-free/ANR/доставка на реальных устройствах.

### 3.8 Что нельзя делать

- Не выключать attestation в production и не скрывать это.
- Не публиковать APK как «production»/«beta» без оговорок.
- Не использовать поддельный Google/Apple аккаунт/адрес.
- Не считать simulator/CI доказательством iOS device security.
- Не обещать iOS beta без Apple Developer Program.

## 4. Путь B: иностранное юрлицо или партнёр

Легальный путь к TestFlight/Play:

1. Юрист/комплаенс выбирает юрисдикцию и структуру: иностранное юрлицо либо
   партнёр-разработчик/издатель с реальной деятельностью.
2. Оформить юрлицо, D-U-N-S (для organization), налоговые/банковские данные.
3. Apple Developer Program + App Store Connect; Google Play Console +
   identity verification/Play App Signing.
4. Соглашения о владении приложением, передаче исходников/артефактов,
   поддержке, data processing (DPA), инцидентах и удалении.
5. Проверить санкции/экспортный контроль/защиту данных и требования магазинов;
   не использовать фиктивный адрес/резидентство.
6. Только после этого — signed TestFlight/Play internal и обычный beta gate.

Нельзя считать иностранный billing address достаточным основанием: аккаунт
должен быть реальным, с реальным владельцем и соблюдением правил.

## 5. Что делать прямо сейчас

1. Зафиксировать ограничение в проектных документах (этот файл) и не
   планировать даты TestFlight/Play до решения.
2. Ответить на 4 вопроса:
   - Google Cloud/Firebase доступны?
   - AWS и Twilio доступны?
   - Приемлем ли Android-only internal dogfood без iOS/Play?
   - Есть ли легальная возможность иностранного юрлица/партнёра?
3. Если Android-only: выбрать attestation-вариант (Key Attestation
   рекомендуется) и FCM/self-hosted push.
4. Параллельно начать юридический трек по иностранному юрлицу/партнёру.

## 6. Что я могу сделать после решения

- добавить protected release workflow для **signed Android APK** (без Play);
- реализовать Android Key Attestation server/client и заменить Play Integrity
  для pilot-режима;
- сделать FCM/self-hosted push конфигурируемым;
- обновить threat model, beta scope, evidence и beta-readiness;
- подготовить private distribution checklist checksums/rollback.

До решения владельца я не буду:
- ослаблять attestation в production;
- имитировать Apple/Google аккаунты;
- заявлять iOS/Play beta-ready;
- коммитить signing keys или секреты.

## 7. Ссылки

- Apple Developer Program: <https://developer.apple.com/programs/>
- Google Play Console: <https://play.google.com/console/about/>
- Play Integrity setup: <https://developer.android.com/google/play/integrity/setup>
- Android Key Attestation: <https://developer.android.com/privacy-and-security/security-key-attestation>
- Apple App Attest: <https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity>
- Текущий план следующего этапа: [next-steps-after-ci.md](next-steps-after-ci.md)
