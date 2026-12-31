# Live PostgreSQL LISTEN/NOTIFY wake-bus evidence — 2026-12-30

Environment:

- PostgreSQL 18.6 local temporary cluster (initdb, trust auth, port 55432);
- database `tessera_live`, no relay schema required by the bus;
- `TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55432/tessera_live`.

Commands:

```powershell
cd server
$env:TEST_DATABASE_URL = 'postgres://postgres@127.0.0.1:55432/tessera_live'
pnpm vitest run test/wake-bus-live.test.ts
pnpm vitest run
```

Result:

- live bus test: **1 passed**;
- full suite with live bus (and the current two-instance relay test): **61 tests, 13 files, 0 failures**;
- default suite without `TEST_DATABASE_URL`: 59 passed, 2 live tests skipped.

Implemented:

- `test/wake-bus-live.test.ts` uses two independent `PostgresWakeBus`
  instances/channels plus two `RelayHub`s.
- Publisher sends only an opaque routing id via `NOTIFY`; subscriber hub
  receives `{"type":"wake"}` on its subscribed socket.
- Test is skipped unless `TEST_DATABASE_URL` is set, so CI without a live
  Postgres does not fail.

Limitations:

- This validates the bus mechanism, not a full two-instance relay HTTP/WS
  deployment, load, failover, or edge WAF (DEV-014).
- The temp cluster was local and removed after the run.
