# Relay per-routing storage quota evidence — 2026-12-30

Commands:

```powershell
cd server
pnpm typecheck
pnpm vitest run
```

Result:

- **59 tests, 11 files, 0 failures**;
- OpenAPI valid;
- relay suite: **15 tests**, including quota/idempotent retry.

Implemented:

- `EnvelopeStore` options:
  - `maxEnvelopesPerRouting` (default **10 000**);
  - `maxBytesPerRouting` (default **64 MiB**).
- `POST /v1/relay/envelopes` returns `429 recipient_storage_full` when the
  recipient routing queue exceeds a quota.
- Existing envelope id is checked before the quota and remains idempotent.
- The check runs inside the insert transaction; quota usage is
  `count(*)`/`sum(size)` for the recipient routing.
- Production config: `RELAY_MAX_ENVELOPES_PER_ROUTING`,
  `RELAY_MAX_BYTES_PER_ROUTING`.
- Unit test verifies the quota rejection and idempotent duplicate behavior.

Limitations:

- Quota is a safety valve, not an edge WAF/DDoS defense.
- The transaction is not serializable; concurrent uploads can briefly overshoot
  the quota.
- `PostgresWakeBus` live multi-instance and load testing remain open
  (DEV-014).
