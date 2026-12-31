# HTTP coverage for device rename and passkey list — 2026-12-31

Added an `identity-http.test.ts` case covering two account-management routes
that previously had service-level but not HTTP-level coverage:

- `PATCH /v1/devices/{deviceId}` with DPoP access headers:
  - 200 response;
  - `IdentityService.listDevices` returns the new encrypted name
    (`HTTP Phone`).
- `GET /v1/account/passkeys` with DPoP access headers:
  - 200 response;
  - one passkey is returned;
  - initial label is `null`.

Command:

```text
server> pnpm test -- identity-http.test.ts
Tests 8 passed (8)
server> pnpm typecheck
OK
```

Full server run after the addition: **74 passed, 2 skipped (76)** across 11
files (13 including the skipped live PostgreSQL tests).

The test also exercises the route-level DPoP proof/access-token path and
ensures account ownership is resolved from the token, not from a request body.
