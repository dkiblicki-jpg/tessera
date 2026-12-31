# Device-status revocation introspection evidence — 2026-12-30

Commands:

```powershell
cd server
pnpm typecheck
pnpm test
pnpm build
```

Result: **59 tests, 11 files, 0 failures**; typecheck/build pass.

Implemented:

- Auth exposes `POST /internal/auth/device-status` (Bearer
  `INTERNAL_SERVICE_TOKEN`) returning `{active}` for a device id. The query
  requires active device **and** active account.
- Auth's own `DeviceAuthenticator` calls local `isDeviceUsable` on every
  authenticated request; pending devices may poll approval, revoked devices are
  rejected without waiting for token expiry.
- Relay's `DeviceAuthenticator` calls an HTTP auth introspection endpoint with a
  5-second per-device cache. Fetch failure, non-200 or malformed response is
  fail-closed.
- Relay requires `AUTH_DEVICE_STATUS_URL` and `INTERNAL_SERVICE_TOKEN`; auth
  requires `INTERNAL_SERVICE_TOKEN`. The shared token is for service mesh only;
  `/internal/*` must not be exposed at the public edge.
- Access TTL remains 2 minutes, refresh revocation stays immediate.
- The existing authenticated internal drain (`/internal/relay/drain`) now also
  closes WebSocket wake sockets for drained routing ids (1008, best-effort) and
  accepts `recovery.reset` as a drain reason.

Tests:

- `relay.test.ts`: an active device is accepted; after introspection reports
  revoked, a fresh DPoP request is rejected with 401.
- `identity-http.test.ts`: internal service token required; active device
  returns `{active:true}`; after `UPDATE devices SET status='revoked'`, returns
  `{active:false}`.
- `device-status.test.ts`: HTTP checker uses the service token, caches for 5s,
  then reflects revocation; a 503 fails closed.
- `relay.test.ts`: drain closes subscribed wake sockets; `recovery.reset` drain
  is accepted and removes envelopes.

Not verified:

- real network/mTLS between auth and relay and production secret-manager
  injection;
- behavioral effect of auth outage on relay availability (deployment decision);
- end-to-end auth outbox -> relay drain -> real WebSocket close latency;
- device attestation and edge WAF (still open).
