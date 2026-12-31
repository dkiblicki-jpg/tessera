# Live two-instance relay wake evidence — 2026-12-30

Environment:

- temporary PostgreSQL 18.6 cluster (trust auth, port 55432);
- dedicated database `tessera_multi2`;
- `TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55432/tessera_multi2`;
- relay migrations `001_relay.sql` and `002_rate_limits.sql` applied by the test.

Command:

```powershell
cd server
$env:TEST_DATABASE_URL = 'postgres://postgres@127.0.0.1:55432/tessera_multi2'
pnpm vitest run test/relay-multi-instance-live.test.ts
pnpm vitest run
```

Result:

- live two-instance relay test: **1 passed**;
- full suite with both live tests: **61 tests, 13 files, 0 failures**;
- default suite without `TEST_DATABASE_URL`: 59 passed, 2 live tests skipped.

Coverage:

- two independent Fastify relay apps share the live `EnvelopeStore` and a
  Postgres LISTEN/NOTIFY channel, with separate `RelayHub` and `PostgresWakeBus`
  instances;
- a WebSocket authenticated to instance B receives `{"type":"wake"}` when an
  envelope is uploaded to instance A;
- the bus carries only the opaque routing id; the envelope is pulled from the
  relay API.

Limitations:

- Verifies two-instance WS wake through the real relay path, not load,
  failover, a Kubernetes/service-mesh deployment, TLS edge or WAF.
- Edge WAF deployment and full deployment topology remain required (DEV-014).
