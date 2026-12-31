# HTTP coverage for device rename and passkey management — 2026-12-31

Added `identity-http.test.ts` cases covering account-management routes that
previously had service-level but not HTTP-level coverage:

- `PATCH /v1/devices/{deviceId}` with DPoP access headers:
  - 200 response;
  - `IdentityService.listDevices` returns the new encrypted name
    (`HTTP Phone`).
- `GET /v1/account/passkeys` with DPoP access headers:
  - 200 response;
  - one passkey is returned;
  - initial label is `null`.
- Full passkey flow over HTTP:
  - `passkey.add` step-up → `POST /v1/account/passkeys/begin`;
  - `POST /v1/account/passkeys/complete` with a second
    `SoftwareAuthenticator`;
  - list shows two passkeys;
  - `PATCH /v1/account/passkeys/{id}` labels the backup;
  - `passkey.remove` step-up → `DELETE` removes the backup;
  - second `DELETE` of the last passkey returns `409` (`last_passkey`).

Command:

```text
server> pnpm test -- identity-http.test.ts
Tests 9 passed (9)
server> pnpm typecheck
OK
```

Full server run after the addition: **75 passed, 2 skipped (77)** across 11
files (13 including the skipped live PostgreSQL tests).

The test also exercises the route-level DPoP proof/access-token path and
ensures account ownership is resolved from the token, not from a request body.
