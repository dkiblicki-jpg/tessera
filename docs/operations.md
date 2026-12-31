# 11. SLO, мониторинг, on-call

## 11.1 SLO (предложение для утверждения)

| SLI | SLO (30 дней) | Error budget | Измерение |
|---|---|---|---|
| Relay availability (upload/pull/ack) | 99.95% | 21m 36s | успешные 2xx/3xx от валидных запросов; исключая 4xx клиента |
| Delivery p95 (online, upload→available) | ≤ 2s | 5% запросов | time from 201 to visible via WS/pull; excluding client offline |
| Upload p95 | ≤ 250ms | 5% | server-side |
| Pull/ack p95 | ≤ 250ms | 5% | server-side |
| Push accepted (FCM/APNs) | ≥ 99.5% | 0.5% | provider 2xx / attempts; best effort |
| Envelope expiry deletion | 100% by TTL+5min | 0 missed | age of expired rows + sweeper lag |
| Ack deletion | 100% immediate | 0 >1min | DB query by ack log (no id) |
| Auth success (valid attempts) | ≥ 99.9% | 0.1% | excluding invalid creds |
| Crash-free sessions | ≥ 99.5% Android/iOS | 0.5% | opt-in crash reporting |
| Account deletion completion | 100% ≤24h | 0 | job/audit |
| P0 incident response | ack ≤15m, update ≤1h | — | on-call process |

Примечания:

- Push SLO зависит от FCM/APNs, не полностью контролируется; считается
  best-effort. Delivery SLO зависит от доступности устройства.
- Error budget policy: если израсходован >50% за 7 дней — заморозка
  feature-релизов, focus reliability; >100% — freeze + postmortem.
- Envelope expiry deletion — hard SLO (privacy/security), не trade-off с
  доступностью. Алерт — немедленно.
- SLO для contact discovery/groups появится с их запуском.

## 11.2 Метрики (без PII)

**Relay:** requests_total{route,status}, latency histogram, envelopes_stored,
envelopes_age_seconds (histogram/quantiles), envelopes_expired_oldest_age,
sweeper_deleted_total, ack_total, ack_latency, upload_bytes, quota_rejects,
ws_connections, ws_drops, push_triggered, push_throttled.

**Auth:** registration_started/verified, login_passkey/totp, failures by
generic reason (no phone/account in labels), rate_limited, lockouts, step_up,
recovery_used, device_approved/revoked, refresh_reuse_detected, kms_errors,
webauthn_errors. Никогда не phone/email/credential id в labels.

**DB/infra:** CPU/mem/disk, connection pool, replication lag, failover,
backup disabled status (relay), KMS latency/errors, network. 
**Mobile:** crash-free sessions (opt-in), ANR, upload/attachment failure,
sync retry, purge success (counts only), no message content, no contacts.

**Security:** auth anomaly rate, envelope rate/account, repeated key-change
events, attestation failures, WAF blocks, admin access, audit write failures.

Traces: sample ≤1% normal; 100% errors? Осторожно: trace attributes без PII,
без envelope id/ciphertext. Never trace auth bodies. Use baggage request id
only. Logs: JSON, no bodies/headers/tokens/phones; redaction; sample.

## 11.3 Алерты (пример)

| Алерт | Условие | Severity | Runbook |
|---|---|---|---|
| RelayExpiryLag | oldest expired >5m or sweeper lag >2m | P1 | RB-01 |
| RelayBackupEnabled | cloud config says backup/PITR on | P0 | RB-02 |
| EnvelopeAgeHigh | p95 age >6d, queue growing | P2 | RB-03 |
| RelayAvailabilityBurn | fast burn error budget | P1 | RB-04 |
| PushFailureHigh | accepted <95% 15m | P2 | RB-05 |
| AuthAnomaly | TOTP/passkey failures or rate limits spike | P2 | RB-06 |
| RefreshReuse | any reuse detected | P1 | RB-06 |
| KMSFailure | errors > threshold | P1 | RB-07 |
| DeviceCompromiseReport | user reports lost device/revocation | P2 | RB-08 |
| AccountDeletionStuck | >24h | P1 | RB-09 |
| PIILogDetected | scanner finds forbidden patterns | P0 | RB-10 |
| AuditWriteFailure | any | P1 | RB-11 |
| RegionDown | health/availability | P1 | RB-12 |
| RelayDrainBacklog | relay_drains pending >5 min or attempts>3 | P2 | RB-16 |
| PrekeyLow | active device OTK count <10 for >15 min | P2 | RB-17 |
| RelayRateLimited | relay 429 ratio >1% for 5 min or sustained bucket saturation | P2 | RB-18 |
| RecoveryAbuse | recovery start >5/24h for any phone, lost-factor recovery >5/15min, claim failures >10%, or SMS warning failures >5% | P2 | RB-19 |

Алерты не должны раскрывать содержимое в notification/chat. On-call
уведомления — generic с runbook id.

## 11.4 On-call

- Primary/secondary rotation, 24/7 для production; follow-the-sun после
  масштабирования. Response: critical P0 ack 15m, P1 30m, P2 next business.
- Pager только для actionable; runbooks и dashboards links.
- Handover: open incidents, risk register, deploys, expiring certificates,
  TTL/backup config, key rotations.
- Access: on-call has break-glass with 2-person approval for prod DB/KMS
  policy changes; no routine access to ciphertext. All access audited.
- Post-incident: blameless review ≤5 business days; action items with owners/
  deadlines; update threat model/runbooks.
- Статус-страница/коммуникации: без технических деталей и без данных
  пользователей; юридические/regulatory уведомления — через legal.

## 11.5 Дашборды

1. **Relay SLO:** availability, latency, queue age, TTL lag, ack, push,
   error budget burn.
2. **Auth/security:** login funnel (aggregate), failures, rate limits,
   refresh reuse, step-up, device approvals, KMS, WebAuthn.
3. **Infra/DB:** health, replication, connections, disk, backup config
   (relay off), KMS, network.
4. **Mobile release:** versions, crash-free, ANR, upload failures, purge
   telemetry (counts), push delivery acceptance.
5. **On-call:** open alerts/incidents, deploy markers, certificate expiry,
   key rotation due, risk register.

Дашборды не содержат PII; доступ ограничен.

## 11.6 Ежедневные/еженедельные проверки

- Relay backup/PITR off (automated assertion каждые 15 минут).
- TTL sweeper alive; queue age; account deletion jobs.
- Certificate expiry ≤30 дней; pin backup availability; HSTS.
- KMS key access anomalies; audit log integrity.
- Dependency/CVE; expired feature flags; open `DEV-*` deadlines.
- Weekly access review, on-call handover, risk register.

## 11.7 Capacity

- Оценить envelopes/sec, средний размер, retention 7d, пик; память/диск.
- Relay DB растёт до 7d максимум; partition drop; monitor disk headroom.
- При росте — shard by recipient routing hash; sender retry; no cross-shard
  sender index. Sharding не должен создавать sender mapping.
- Account DB — auth metadata only; растёт с пользователями.
- KMS request rate (TOTP/phone/push) — кэширование data keys? Кэш секретов
  осторожно; не логировать. Может потребоваться KMS quota increase.
- Push provider quotas/throttling.

## 11.8 DR/BCP

- Account DB: automated PITR, cross-region backup (если residency
  разрешает), restore drill quarterly; RPO≤5m, RTO≤30m.
- KMS: provider replication/backup; key recovery runbook; no message keys.
- Relay: no backup; on region loss, redeploy empty; sender retry. Document
  data loss and communicate? Пользовательские сообщения могут быть
  недоставлены; UI retry.
- Rebuild infra from IaC; runbook for total loss of region.
- Audit: immutable storage with retention lock; restore test.
- Restore drills must verify that envelopes are not present in account DB
  backups and relay backups remain disabled.

## 11.9 Feature flags / kill switches

- Флаги для: push generic fallback, attestation enforcement, contact
  discovery (v1.1), group (v1.1), screenshot policy, strictness of root/
  jailbreak.
- Флаги не могут отключать E2EE, TTL, retention, pinning, 2FA, step-up.
- Изменение флага — через change management, audit, staged; kill switch для
  аварии должен иметь runbook и не хранить контент.
- Remote config не содержит секретов; подписан; клиент проверяет.
