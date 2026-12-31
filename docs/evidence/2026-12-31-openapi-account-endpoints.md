# OpenAPI account/passkey coverage evidence — 2026-12-31

The v1 OpenAPI contract was missing the account-management endpoints added
while closing the beta blockers.

Added paths:

- `PATCH /v1/devices/{device_id}` — rename device.
- `POST /v1/account/recovery-codes/rotate`.
- `POST /v1/account/totp/reset`.
- `GET /v1/account/passkeys`.
- `POST /v1/account/passkeys/begin`.
- `POST /v1/account/passkeys/complete`.
- `PATCH /v1/account/passkeys/{passkey_id}` — label.
- `DELETE /v1/account/passkeys/{passkey_id}` — remove.

Added components:

- `Passkey` schema (metadata + nullable label).
- `PasskeyId` path parameter.

Verification:

```text
npx --yes @redocly/cli@2.99.0 lint openapi.yaml
validating openapi.yaml...
openapi.yaml: validated in 59ms
Woohoo! Your API description is valid.
```

The lint still reports 76 pre-existing style warnings (missing operationId,
missing 4XX responses on many operations, license metadata), but no errors.
Those warnings are not beta blockers, though operationIds are desirable before
client generation.
