# 7. Retention, удаление и доказательства

## 7.1 Инвариант

- Сервер **не хранит историю переписки**.
- Server-side envelopes: TTL ≤ 7 суток, удаление после ack или expiration.
- Local history: ровно 7 суток, включая вложения/thumbnails/кэш/FTS/
  уведомления.
- Удаление — не только логическая пометка; данные должны стать недоступны,
  а ключи шифрования — уничтожены/ротированы там, где это возможно.

## 7.2 Расписание

| Данные | Где | Срок | Триггер | Механизм |
|---|---|---|---|---|
| Message ciphertext envelope | Relay DB | ≤7 суток | ack / expiry | DELETE + TTL sweeper + partition drop |
| Envelope после ack | Relay DB | 0 (немедленно) | ack | DELETE; идемпотентный 204 |
| Envelope backup/PITR | — | отсутствует | by design | backup disabled, separate cluster, config audit |
| Message plaintext | Устройство | 7 суток | expires_at | purge job + UI not render; delete rows/files |
| Attachment chunks | Устройство | 7 суток | expires_at | delete file/chunks, keys, cache |
| Thumbnails | Устройство | 7 суток | expires_at | delete encrypted blobs; no system gallery auto |
| Local FTS/index | Устройство | 7 суток | expires_at | delete rows, rebuild/optimize |
| Notification payloads | Устройство/ОС | немедленно после показа/отзыва | app cleanup | cancel notifications, no content in push |
| Server phone/auth metadata | Accounts DB | аккаунт + legal retention | delete account/step-up | delete; phone enc erased |
| TOTP/recovery/passkeys | Accounts DB | аккаунт | account delete | delete; rotate |
| Recovery requests | Accounts DB | pending до expiry (7d); cancelled 1d; claimed 30d | time/claim/cancel | delete; no plaintext codes/claim secret |
| Push tokens | Accounts DB | до отзыва/аккаунта | disable/logout | delete; encrypted at rest |
| Device/prekeys | Accounts DB | до revoked/delete | revoke/account delete | delete; no private keys |
| Audit events | Audit storage | 365 дней (policy) | time | retention lock/delete; no PII content |
| Application logs | Log backend | 14 дней (edge 1–7) | time | expiration; PII redaction; no bodies |
| Crash reports | Crash backend | 90 дней (opt-in) | time | delete; scrub; no content |
| Account deletion audit | Audit | 365 дней | time | minimal event; no phone/name |
| Legal hold (exception) | — | individual written approval | court order | minimize, no content, never create keys |

Рекомендуется разделять retention для security-логов (365 дней) и debug-
логов (14 дней); конкретные значения утверждаются legal/D PO. Значения выше —
предложение, не юридическая консультация.

## 7.3 Сервер: удаление envelopes

### 7.3.1 Механизмы

1. Ack: транзакционный `DELETE FROM offline_envelopes WHERE id=$1 AND
   recipient_routing_id=$2`. Проверка прав на routing id — по DPoP-сессии.
2. TTL: периодический sweeper (60s) удаляет `expires_at < now()`;
   партиции по дате удаляются по расписанию. Принудительное удаление на
   каждом узле/реплике.
3. Запрет на восстановление: relay-кластер не имеет backup/PITR, WAL
   archive, логических дампов. Репликация — только для HA, не в backup
   region. При аварии данные могут быть потеряны; восстановление — из
   локальной записи отправителя/повторная отправка.
4. No indexes/content search. Операционный индекс `(recipient, expires)` не
   хранит контент для поиска; он нужен для выдачи/удаления. Это не search
   index.
5. В приложении/логи не пишутся id envelopes и ciphertext. Метрики — только
   агрегаты (размер, количество, возраст).
6. Доступ support/admin к relay DB запрещён; break-glass только с
   юридическим основанием и логированием (без чтения ciphertext? решение
   security). v1.0: no human access; только автоматизация.

### 7.3.2 Доказательства

- Integration test с fake clock: envelope исчезает после ack; после 7d+1s;
  TTL >7d отвергается; проверка CHECK constraint.
- IaC policy test: `backup_enabled=false`, `point_in_time_recovery=false`,
  no snapshot schedule; cloud API audit (AWS Config/GuardDuty) screenshot.
- Database audit: запрос к каталогу/схеме подтверждает отсутствие запрещённых
  таблиц/колонок и наличие TTL constraint.
- Logs: sample logs показывают отсутствие ciphertext/phone/token.
- Runbook evidence: ежеквартальный tabletop «relay потерян» и проверка
  отсутствия попыток восстановления.
- Отдельный документ deletion evidence для каждого инцидента/релиза.

## 7.4 Клиент: удаление локальной истории

### 7.4.1 TTL

- `expires_at` устанавливается при получении/создании: `min(created_at+7d,
  received_at+7d)`; для локальной истории «ровно 7 суток» — от времени
  получения сообщения (или отправки для исходящего). Серверный TTL не
  является источником истины для локального; клиент сам считает.
- UI показывает оставшееся время/дату; после expires_at сообщение не
  отображается и удаляется.
- Clock tampering: нельзя полагаться только на системные часы. Использовать
  монотонно сохраняемый `received_at` + проверку на необычный сдвиг; если
  часы сдвинуты назад/вперёд, conservative policy: purge по максимуму
  (не продлевать жизнь); при сдвиге назад — не увеличивать срок. Серверный
  timestamp не является PII, но не должен использоваться для продления.
- При удалении сообщения удаляются: ciphertext/payload, plaintext rows,
  attachment refs, chunks, thumbnails, FTS entries, notification,
  draft? Черновики тоже локальные и подпадают под TTL. 
- Групповые/системные события — в v1.1.
- 7 суток — hard ceiling; пользовательский «экспорт» не создаёт серверную
  копию; экспорт файла — явное действие, предупреждение, файл вне app sandbox
  контролируется ОС/пользователем.

### 7.4.2 Расписание очистки

- onAppLaunch, onForeground, onBackground, onUnlock;
- таймер в foreground (например, каждые 60s) + при изменении времени;
- WorkManager (Android) periodic + one-time; constraints battery/network не
  должны блокировать очистку (cleanup разрешён без сети);
- BGTaskScheduler (iOS) best effort; on next launch.
- Push cleanup-сигнал (generic) может запускать задачу, но не гарантируется.
- При исчерпании диска/low memory — cleanup в первую очередь.

### 7.4.3 Secure deletion

- SQLCipher `secure_delete=ON`, `VACUUM`/checkpoint после очистки,
  удаление WAL/journal.
- Удаление файлов chunks/thumbnails; очистка temp/cache; `NSFileManager`
  remove; Android `deleteFile`.
- Крипто-стирание: при logout/account delete/wipe — удалить DEK, KEK alias,
  wrapped blobs; остаточные ciphertext-блоки становятся нечитаемыми. При
  смене пароля/ключа — rekey и удаление старого ключа.
- Flash storage / copy-on-write: физическое гарантированное затирание
  невозможно. Полагаемся на: (a) шифрование at rest, (b) уничтожение ключа,
  (c) `secure_delete`/VACUUM как defense in depth. Это отражено в
  threat model; для очень чувствительных данных — полный сброс устройства
  пользователем.
- Thumbnails не должны попадать в системный thumbnail cache/photo library
  без явного экспорта.

### 7.4.4 OS backup

- Android: `android:allowBackup="false"`; `dataExtractionRules` (API 31+)
  exclude; `fullBackupContent` exclude; проверка `adb backup`/cloud backup.
- iOS: exclude DB/attachments from iCloud Backup; Keychain
  `ThisDeviceOnly`; app container not included in backup. Проверять на
  устройстве/iCloud.
- Snapshots/recents: FLAG_SECURE / blur; notification generic; no preview.
- При включении пользовательского encrypted backup (если появится) —
  только пользовательский ключ, не на сервере; отдельный scope. В v1.0
  функции нет.

## 7.5 Удаление аккаунта

1. Пользователь: Settings → Account → Delete; UI объясняет, что история на
   сервере отсутствует, локальная история будет удалена, envelopes будут
   удалены, восстановление аккаунта невозможно без recovery-процедуры.
2. Step-up (passkey UV + TOTP); подтверждение ввода.
3. Сервер:
   - немедленно отзывает все refresh-сессии, DPoP-привязки, устройства;
   - удаляет prekeys, pending approvals, passkeys, TOTP secret, recovery
     hashes, push tokens, phone encrypted/hmac, display name;
   - удаляет envelopes, адресованные routing id устройств;
   - помечает account deleted; минимальный audit event;
   - возвращает подтверждение; UI очищает локальные данные.
4. Срок удаления: auth/device/key data — в пределах 24 часов (реально
   немедленно/в транзакции); backup accounts DB может содержать удалённые
   данные до истечения PITR (например, 35 дней) — это юридически
   значимый остаток backup. Требуется: backup/PITR retention для accounts
   минимизировать; documented (e.g., 35 дней). Для удаления персональных
   данных по GDPR может потребоваться более короткий срок/процедура
   suppression. Это открытый legal-вопрос.
5. Audit: account deletion event без телефона/имени; retention 365 дней.
6. Push: provider token удалён; локальные уведомления отменены; no content.

## 7.6 Legal requests и retention exceptions

- По умолчанию сервер не имеет сообщений. Legal request не может быть
  выполнен в части «история переписки» — её нет. 
- Envelopes могут быть предоставлены, если ещё не удалены; они ciphertext,
  без sender, но с routing id/time/size. Legal должен оценить применимость.
- Legal hold может потребовать приостановить удаление конкретных envelopes
  или audit. Это исключение из TTL, должно быть письменно одобрено
  counsel/security, ограничено по времени, журналировано. Оно не создаёт
  plaintext и не даёт ключей. В v1.0 не реализована автоматическая
  legal-hold функция; процесс ручной и требует изменения конфигурации.
- Нельзя хранить «на всякий случай» или отключать TTL для удобства.
- Transparency report: агрегированные запросы, если разрешено law.

## 7.7 Аудит и доказательства

Артефакты, которые нужно приложить к релизу:

1. Backup config relay: off (PITR, snapshots, WAL archive, dumps).
2. Schema diff: отсутствие запрещённых таблиц/колонок; TTL constraints.
3. Test report TTL/ack/expiry (server) и local purge (Android/iOS).
4. Device test report: SQLCipher encrypted, no backup, no logcat plaintext.
5. Runbook dry-run: account deletion, relay loss, legal request.
6. Retention schedule подписан legal/D PO.
7. Deletion evidence для каждого инцидента.

## 7.8 Остаточные риски

- Backups accounts DB (PITR) могут хранить удалённые auth metadata до
  истечения backup retention. Нужно минимизировать/оговорить.
- Relay HA replica может содержать envelope до TTL; это не backup, но
  доступно администратору. Ограничить доступ; encryption at rest.
- Flash wear-leveling/копии ОС могут сохранять удалённые блоки; crypto-erase
  ключа — основная защита.
- Push/SMS провайдеры могут хранить metadata по своим политикам; договорный
  контроль.
- Crash/OS logs могут содержать generic stack traces; scrub + opt-in.
