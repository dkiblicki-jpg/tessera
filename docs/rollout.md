# 13. План выхода в production

## 13.1 Предусловия (exit criteria предыдущей фазы)

- Закрыты/приняты `DEV-*` с high residual risk; AGPL решён (DEV-009).
- Независимый crypto review интеграции libsignal и attachment encryption.
- Mobile pentest (Android+iOS), MASVS/MASTG; high/critical исправлены.
- Privacy review + утверждённые privacy policy, Data Safety, labels.
- TTL/backup evidence: relay backup off, TTL tests, local purge tests.
- Packet capture: no plaintext; pinning/MITM тест.
- Auth e2e: passkey+TOTP, new-device approval, step-up, recovery.
- Load/soak/chaos; DR drill; SLO/алерты/runbooks/on-call утверждены.
- App Store/Google Play readiness: account deletion, permissions, export
  compliance, AGPL disclosures, content rating, support URL.
- Юридические договоры SMS/push/KMS/cloud, DPA, data residency.

## 13.2 Этапы

### Этап 0. Internal dogfood (4–6 недель)

- Только сотрудники; отдельная среда/аккаунты/домен.
- 1:1 текст+фото; Android/iOS internal builds; no groups/contacts.
- Цель: стабильность, UX, TTL, push, key verification, new device.
- Метрики: crash-free, delivery, TTL; ежедневный review.
- Блокеры: plaintext/leak, auth bypass, TTL failure, key change silent.

### Этап 1. Закрытая бета (8–12 недель)

- 200–1000 внешних пользователей (NDA/opt-in), TestFlight/Play internal/
  closed track.
- Feature flags: 1:1 on; push generic; groups off; contacts off.
- Security monitoring, bug bounty limited? Bug report channel.
- Pen-test после beta-фидбека; TTL/устройство/backup проверки.
- Цель: реальные сети/устройства, support load, recovery flows.
- Go/No-Go: no P0/P1; high/medium accepted; crash-free ≥99.5%; TTL 100%.

### Этап 2. Staged rollout

- Server: 1 region multi-AZ → 2nd region (account active-passive or per
  design) после SLO; relay per region no backup.
- Mobile: Play staged rollout 1% → 5% → 20% → 50% → 100%; App Store phased
  release (manual/groups) 1% → ...; держать минимум 72h между шагами.
- Feature flags: enforce attestation gradually; no changes to E2EE/TTL.
- Monitoring: error budget burn, crashes, delivery, auth, push, TTL.
- Критерии расширения: SLO met, no P0/P1, crash-free ≥99.5%, TTL/backup
  configs green, support ticket rate acceptable.
- **Rollback triggers:** plaintext/leak, TTL failure, server can decrypt,
  auth bypass, pinning failure, spike в crash/ANR, delivery degradation,
  backup enabled, legal order requiring data not available.
- Rollback: feature flag off (server), halt staged rollout (Play/App Store),
  server rollback to previous compatible version (N-1/N-2), client cannot
  downgrade but server supports current+previous. No rollback that weakens
  E2EE/TTL/pinning. If critical: force update warning/block old versions after
  grace period (documented).

### Этап 3. GA

- 100% after 2 weeks stable at 50% + security sign-off.
- On-call 24/7; status page; support runbooks; legal process.
- Post-launch: 30-day hypercare, weekly SLO/incident review.

## 13.3 Rollback plan (детально)

| Компонент | Rollback | Ограничения |
|---|---|---|
| Server API | deploy previous digest, feature flag off | schema migrations backward-compatible (expand/contract); no data loss; envelopes TTL unaffected |
| Relay | previous version; if queue data loss — sender retry | never restore envelopes from backup |
| Auth | previous version; keep JWKS old+new; revoke only if compromised | passkey/TOTP flows must be compatible; no disabling 2FA |
| Android | halt staged rollout; server flag; emergency update | cannot uninstall; maintain N-1 compatibility |
| iOS | halt phased release; App Store expedited review if critical | same |
| KMS keys | old key remains for decrypt during rotation window | app must decrypt old data; key compromise → revoke |
| TLS/pins | deploy cert; app pins must already have backup | backup pin critical; emergency app update if leaf pin only |

**Запрещённые rollback-действия:** включать backup envelopes, продлевать TTL,
отключать E2EE/pinning/2FA/step-up, возвращать plaintext-логи, ослаблять
retention, удалять audit, хранить sender в envelope.

## 13.4 Поддержка

- Support не имеет доступа к переписке (её нет) и не может её восстановить.
- Tier 1: инструкции по восстановлению доступа (recovery codes/passkey/TOTP),
  отзыву устройств, удалению аккаунта; no technical crypto details.
- Tier 2: identity verification для sensitive (без запроса сообщений),
  incident escalation.
- SLA: first response 24h (critical 1h); account access issues priority.
- Скрипты не просят пользователя присылать сообщения/ключи/скриншоты чатов;
  для диагностики — только generic версия/лог без контента (пользователь
  может отказаться).
- Отзыв устройства/аккаунта — in-app; support-assisted только по
  утверждённой процедуре (recovery codes/re-verification).
- FAQ: «Почему после переустановки нет истории?», «Почему сообщение не
  доставлено?» (envelope lost/retry/7d), «Почему новый телефон требует
  подтверждения?», «Почему пропали сообщения через 7 дней?», «Почему нет
  групп/контактов?» (scope).
- Privacy requests: доступ/удаление. Сервер не может выдать историю; выдать
  metadata/audit по запросу с identity verification.
- Incident communications — через legal/security, не support.

## 13.5 On-call и поддержка сервисов

- 24/7 on-call до GA-этапа 3; primary/secondary, escalation.
- Runbooks (docs/runbooks.md), dashboards, status page.
- Vendor contacts: cloud/KMS/SMS/push; escalation paths; status feeds.
- Capacity/quotas; certificate/key rotation calendar.
- DR drill before GA and quarterly.

## 13.6 Мониторинг после запуска

- Daily: TTL lag, backup off, auth anomalies, push, crash-free, queue age.
- Weekly: SLO/error budget, vulnerabilities, access review, support trends.
- Monthly: restore drill/account deletion sample, key rotation due, privacy
  review of new data.
- Quarterly: tabletop, DR failover, penetration retest, trust/transparency
  review.

## 13.7 Критерии остановки/отзыва

- Обнаружен plaintext на сервере/в сети/в логах.
- Backup/PITR relay включён или envelopes старше TTL.
- Сервер получил ключи расшифровки/реализован escrow.
- Auth bypass/2FA removable; новый device без approval; step-up bypass.
- TLS pinning обходится; HTTP fallback; сертификат/ключ скомпрометирован.
- Critical supply-chain compromise/unsigned build.
- Legal/regulatory требование, которому нельзя соответствовать без нарушения
  принципов.
- Массовая потеря доступа/данных из-за дефекта.
При остановке: kill switch/feature flag, pause rollout, уведомить
пользователей, открыть incident, устранить root cause, повторить gates.

## 13.8 Метрики успеха запуска

- Crash-free ≥99.5%, relay availability ≥99.95%, delivery p95 ≤2s.
- TTL deletion 100%, backup off 100%.
- Auth success ≥99.9%; support tickets по восстановлению доступа ниже
  порога; no increase account takeover.
- User retention/engagement — продуктовые, без сбора контента; только
  агрегированная статистика (согласие/политика).
- Security: no critical/high, bug bounty triage SLA, incident MTTR.

## 13.9 Что не делать при запуске

- Не включать группы/контакты «за флажком» без готовности и review.
- Не добавлять серверный поиск/бэкапы/веб-историю для удобства.
- Не ослаблять TTL/pinning/2FA ради роста.
- Не добавлять analytics SDK, читающие контент/контакты.
- Не обещать «полную конфиденциальность» без оговорок о метаданных,
  провайдерах и компрометации устройства.
