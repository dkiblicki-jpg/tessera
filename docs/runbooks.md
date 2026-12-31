# 12. Runbooks и incident response

Все действия — с записью в incident channel и audit. Не вставлять ciphertext,
phone, tokens, ключи в чат/тикеты. Диагностика — по агрегатам/метрикам.
Break-glass — 2 человека, time-bound, audited.

## 12.1 Incident response plan

### Severity

| Sev | Определение | Пример | Response |
|---|---|---|---|
| P0 | Утечка plaintext/ключей; сервер может расшифровать; backup envelopes обнаружен; supply-chain compromise; массовый account takeover | TTL disabled, DB dump | Немедленный incident commander, все hands, customer/legal notification, возможен shutdown |
| P1 | Нарушение E2EE-инварианта/доступности критичного сервиса; утечка metadata большого масштаба; KMS compromise | Relay backup enabled, auth outage, key leak | Ack 15m, mitigation, status page |
| P2 | Деградация SLO, ограниченная утечка PII/метаданных, push outage | queue age high, SMS provider down | Ack 30m, fix in hours |
| P3 | Low impact, no data | UI bug, non-sensitive alert | Next business |

### Роли

- **Incident Commander (IC):** координация, решения, коммуникации.
- **Security Lead:** оценка компрометации, ключи, evidence.
- **SRE/On-call:** инфраструктура, mitigation, DR.
- **Privacy/Legal:** уведомления, regulatory, legal requests.
- **Comms:** статус-страница/пользователи/пресса (по согласованию).
- **Scribe:** timeline, decisions, evidence hashes (без секретов).

### Процесс

1. Detect/alert → on-call ack; классификация.
2. Open incident channel; assign IC; create timeline.
3. Contain: isolate, revoke, disable path, rotate keys; preserve evidence
   (hashes, snapshots) без копирования plaintext/секретов в незащищённые
   места.
4. Eradicate/recover: patch, rebuild from IaC, restore account DB; relay
   envelopes **не восстанавливать**. Если нужно — пустой relay + retry.
5. Verify: tests, TTL/backup config, E2EE, auth, logs.
6. Communicate: internal status, users (если требуется), regulators.
7. Postmortem ≤5 дней; action items; update threat model/runbooks.
8. Evidence: timeline, affected systems/data categories, root cause,
   detection, response, lessons, signatures.

### Уведомления

- P0/P1: legal/privacy решает сроки и текст; regulatory (GDPR 72h и др.)
  — с юристом. Не обещать «ничего не произошло» без доказательств.
- Пользователям: понятный язык, какие данные затронуты, что делать
  (сменить passkey/TOTP/recovery codes, отозвать устройства), без
  технических деталей, помогающих атакующему.
- Не включать в уведомления телефоны/сообщения других пользователей.

### Evidence handling

- Хранить в encrypted, access-controlled storage; chain of custody.
- Не копировать plaintext/ключи; для криминалистики — hash/metadata.
- Legal hold — отдельный процесс; TTL исключение письменно.

## 12.2 RB-01: TTL sweeper lag / expired envelopes

**Alert:** `RelayExpiryLag`, `EnvelopeAgeHigh`.

1. Проверить dashboard: sweeper job, DB time, replication, disk/locks.
2. Убедиться, что TTL CHECK/constraint не изменены (schema diff).
3. Если job упал — перезапустить; если DB lock/overload — scale/read
   pressure; не отключать удаление.
4. Проверить oldest expired age; если >5 мин — P1.
5. После восстановления: подтвердить, что `SELECT count(*) WHERE expires_at
   < now()` = 0; метрика; запись.
6. Root cause: deploy? clock skew? partition? missing job? 
7. Если обнаружили envelopes старше 7d — P0 (privacy incident); оценить
   причину, уведомить security/privacy, исправить, evidence.

**Запрещено:** увеличивать TTL, отключать constraint, восстанавливать
удалённые envelopes.

## 12.3 RB-02: Relay backup/PITR включён

**Это P0.** Backup с envelope нарушает ключевой инвариант.

1. Немедленно остановить backup/snapshot job, отозвать доступ.
2. Удалить/пометить существующие backup artifacts по процедуре провайдера
   (с подтверждением; encrypted, но всё равно не должны существовать).
3. Оценить, когда включили, какие данные попали, кто имел доступ.
4. Ротировать credentials/доступы к relay DB.
5. Incident commander, security, legal/privacy; оценить уведомления.
6. Исправить IaC/policy; добавить preventive control (SCP/guardrail,
   config rule); тест.
7. Evidence: config history, dates, access logs (metadata), deletion
   confirmation.

## 12.4 RB-03: Relay queue growth/age high

1. Проверить push delivery/WS, recipient online, rate, large attachments,
   retry storm, sweeper.
2. Убедиться, что TTL enforcement работает; не увеличивать max TTL.
3. Масштабировать relay/DB; backpressure клиентам (429) с jitter; не терять
   sender retry.
4. Если причина — malicious sender: rate limit/quota/attestation; не
   привязывать envelope к sender в БД. Временные in-memory counters.
5. Если DB/region — аварийный runbook; envelopes не восстанавливаются.
6. Мониторить error budget; postmortem.

## 12.5 RB-04: Relay availability / failover

1. Detect region/AZ/DB failure.
2. Failover DB (if HA) / route to healthy AZ; verify TTL/backup off.
3. Если region loss: relay стартует пустым; envelopes потеряны by design;
   sender retry из локальной записи. Не восстанавливать из backup.
4. Auth/account plane может продолжать работать; device re-home если
   предусмотрено.
5. Проверить pin/certs/DNS; статус-страница.
6. Post-incident: RTO/RPO; lost envelopes report (aggregate, no content).

## 12.6 RB-05: Push provider outage/leak

1. Verify FCM/APNs errors/throttling; payload generic.
2. Fallback: pull/WS; rate limits; no content in notification.
3. If provider compromised: rotate server credentials/tokens, invalidate push
   tokens, notify users (если metadata).
4. Confirm no message/sender/attachment in provider payload/logs.
5. Postmortem; consider provider regions/fallback.

## 12.7 RB-06: Auth anomaly / account takeover / refresh reuse

1. Investigate aggregate rate limits, TOTP/passkey failures, refresh reuse,
   device approvals. No phone numbers in labels.
2. If refresh reuse: revoke family, all sessions for account/device; require
   step-up; notify.
3. If brute force/credential stuffing: edge rate limits, lockouts, attestation,
   WAF; do not reveal account existence.
4. If passkey/TOTP compromise: revoke factor, rotate TOTP, re-enroll passkey,
   rotate recovery codes, revoke sessions/devices, audit.
5. If SIM swap/SMS: revoke sessions, step-up, contact user, maybe block SMS
   fallback; legal/provider coordination.
6. Postmortem; update threat model/controls.

## 12.8 RB-07: KMS/HSM failure/compromise

1. If availability: failover to replica/region; auth may degrade (TOTP/phone
   decrypt). Do not store plaintext secrets as workaround.
2. If compromise: rotate affected keys, revoke sessions, assess what data
   (auth secrets, phone, push tokens), not message keys. Incident P1/P0
   depending scope.
3. Re-encrypt with new KMS keys; invalidate old.
4. Notify users if auth data involved; step-up all.
5. Evidence; forensic review of KMS audit.
6. Do not disable auth factors/retention to restore service.

## 12.9 RB-08: Device lost/compromised / new device abuse

1. User revokes device in app (or support-assisted with identity verification);
   server revokes sessions/refresh/prekeys, removes envelopes addressed to it.
2. Other devices notified (generic push); audit.
3. If all devices compromised: revoke all, reset TOTP/passkeys/recovery codes
   via recovery with 72h; account may be unrecoverable if no codes.
4. Check key-change warnings on contacts; safety numbers.
5. Revocation propagation: auth checks `isDeviceUsable` per request; relay
   calls `/internal/auth/device-status` with a 5s cache and fails closed. If
   auth introspection is unavailable, relay returns errors; do not bypass the
   check or expose `/internal/*`. The authenticated relay drain closes
   WebSocket wake sockets for revoked routing ids; if drain delivery is
   unavailable, the next HTTP request is denied and the token expires within
   2 minutes.
6. Do not attempt to recover old history from server (does not exist).

## 12.10 RB-09: Account deletion stuck

1. Check job/transactions/errors; account status deleting.
2. Retry; delete auth data/devices/keys/push tokens; relay envelopes.
3. Verify no remaining phone/tokens/keys; audit minimal.
4. Blocked by legal hold? escalate legal; do not silently keep data.
5. Notify user with timeframe; escalate P1 if >24h.

## 12.11 RB-10: PII/plaintext в логах/трейсах/crash

1. P0 if message content/keys/tokens; stop log pipeline/exposure, restrict
   access, delete logs, rotate leaked secrets.
2. Identify source/query; patch redaction; add tests/scanner.
3. Assess scope/retention/provider; notify privacy/legal.
4. Preserve minimal evidence (no plaintext copies).
5. Postmortem; scanner CI and runtime.

## 12.12 RB-11: Audit pipeline failure

1. Ensure events are buffered securely (no plaintext/PII); avoid unbounded
   local queue.
2. Restore append-only storage; verify hash chain integrity; alert security.
3. If gaps — document period; compensating controls; do not fabricate.
4. Audit access/retention; incident if tampering.

## 12.13 RB-12: Region/DR

См. RB-04 и operations. Account DB restore drill; relay no restore. Проверить
RPO/RTO; communicate history not restored.

## 12.14 Legal request runbook

1. Legal intake validates jurisdiction/process; preserve request; do not
   search for message history (does not exist).
2. Data available: account metadata, devices/public keys, auth records,
   push tokens, audit, and current envelopes (ciphertext, routing id, size,
   TTL) if any. No plaintext/keys/social graph.
3. Security/Legal minimizes and approves scope; no over-collection; no new
   data creation.
4. Export via secure process; record request internally; notify user if
   legally permitted.
5. Do not disable TTL/backup except legal hold with written approval; if
   preserved, document.
6. Transparency report (aggregate) if lawful.
7. Never comply with request for backdoor/decryption keys (none exist).

## 12.15 RB-16: Relay drain outbox backlog

**Alert:** `RelayDrainBacklog`.

1. Проверить `relay_drains` pending по age/attempts (без routing ids в
   логах/чате).
2. Проверить доступность relay internal endpoint, mTLS/service mesh, JWKS,
   internal JWT audience `AUTH_AUDIENCE:internal`, system time.
3. Проверить, что `/internal/*` **не** опубликован edge; при обнаружении —
   P0 (внутренний drain endpoint).
4. Причина transient — оставить retry (backoff ≤1h); при затяжном — включить
   ручной/ускоренный процесс, не отключая TTL fallback.
5. Account delete/device revoke не откатывать; TTL ≤7 суток остаётся
   fallback. Если drain недоступен дольше TTL — инцидент privacy, оценить
   scope и уведомить security/privacy.
6. Проверить, что auth не логирует routing ids и что relay не логирует ids.
7. Исправить сеть/ключи/деплой; подтвердить, что очередь пуста. Postmortem.

## 12.16 RB-17: Prekey exhaustion / bundle failures

**Alert:** `PrekeyLow` or elevated bundle 404.

1. Проверить по агрегатам, какие устройства имеют <10 unconsumed OTK;
   не логировать device UUID/routing id в тикетах без необходимости.
2. Проверить, что клиент вызывает `POST /v1/devices/{id}/keys` и получает
   новые prekeys; проверить rate limit и auth scopes.
3. Проверить, что bundle возвращает signed/Kyber; если нет — устройство
   должно перерегистрировать prekeys.
4. Не отключать расход OTK и не возвращать уже consumed prekey повторно.
   Bundle без OTK допустим libsignal, но ухудшает PFS; клиент должен
   восстановить пул.
5. Проверить, не злоупотребляет ли кто-то bundle endpoint (rate limit
   60/5min); при атаке — rate limit/блокировка на edge.
6. Если затронуты новые сессии — уведомить mobile/on-call, проверить
   деградацию, но не создавать серверные ключи/сессии.

## 12.17 RB-18: Relay rate-limit storm

**Alert:** `RelayRateLimited`.

1. Различить abuse, retry storm и ошибку клиента: смотреть route/status/aggregate,
   не логировать device id/routing id/токены.
2. Проверить edge WAF и лимиты: upload 60/мин, pull 120/мин, ack 120/мин на
   устройство; 429 должен содержать `Retry-After`.
3. Проверить, не является ли причиной массовый reconnect/poll после инцидента;
   при необходимости временно увеличить окно/лимиты с security review.
4. Не отключать rate limits полностью и не добавлять обход по IP для
   authenticated routes.
5. Проверить DB `relay_rate_limits`: строки должны истекать и удаляться sweeper;
   bucket — hash, не raw device id.
6. Если лимит исчерпан легитимным устройством — клиент использует backoff и
   pull-интервал; после стабилизации вернуть штатные значения.

## 12.18 RB-19: Recovery abuse / stuck recovery

**Alert:** `RecoveryAbuse`.

1. Проверить агрегаты: число start/claim/cancel, долю отказов argon2, SMS
   warning failures. Не логировать phone, recovery codes, claim secret.
2. Подтвердить, что pending request можно увидеть в trusted-device list и
   отменить; не раскрывать claim secret в логах/тикетах.
3. При подозрении на захват: не выполнять claim вручную; заблокировать
   подозрительные request и проверить audit `recovery.request/claim/cancel`.
4. Проверить, что 72h delay не обходится: claim до `not_before` должен
   отклоняться, использованные коды не возвращаются. Для lost-passkey/lost-TOTP
   recovery проверить, что recovery ticket одноразовый, а lost-passkey заменяет
   старые passkeys.
5. Если Twilio недоступен: предупредить security, проверить trusted-device
   видимость; не отключать 72h. Рассмотреть email/доп. канал (DEV-019).
6. После легитимного claim старые identity keys потеряны безвозвратно;
   подтвердить, что пользователь завершил enrollment новых факторов.

## 12.19 Tabletop exercises

- Сервер скомпрометирован (KMS/DB) — что раскрыто, что нет.
- Устройство украдено — revoke, lock, history.
- Relay backup случайно включён.
- Push provider утёк metadata.
- Supply-chain compromise npm/CocoaPods.
- Legal request на «всю переписку».
- TTL sweeper остановлен на 48 часов.
- AGPL-претензия/лицензионный аудит.
Проводить минимум 2 раза в год; фиксировать улучшения.
