# On-prem auth foundation and invite-only onboarding — 2027-01-01

Добавлено для self-hosted pilot:

- `server/migrations/accounts/007_invite_registration.sql`:
  - phone columns in `accounts` become nullable;
  - `registration_invites` with code hash/expiry/consumption.
- `IdentityService.createInvite` / `redeemInvite`:
  - invite code is random (24 bytes base64url), stored only as SHA-256;
  - one-time redemption; pending account without phone; registration ticket.
- HTTP route: `POST /v1/registration/invite` with `{code}`.
- `server/scripts/create-invite.ts` / `pnpm invite:create`:
  - operator-only invite issuance; no admin UI yet.
- `server/src/identity/local-kms-file.ts`:
  - loads 32-byte master key + P-256 JWT private key from restrictive files.
- `server/src/onprem-auth-main.ts`:
  - local KMS, disabled SMS, no Play Integrity/App Attest; invite-only;
  - relay drain URL/internal token and local auth/JWKS config;
  - `pnpm dev:auth:onprem`.
- `server/scripts/init-onprem.ts` / `pnpm onprem:init`:
  - generates master.key + P-256 JWT key with 0600 permissions and refuses
    overwrite.
- Relay `PUSH_WAKE_URL` is now optional; without it, relay uses a no-op wake
  publisher (WebSocket/pull remaining).
- `server/.env.onprem.example` documents required env.

Validation:

- full server suite: **81 passed, 2 skipped (83)** (13 test files passed,
  2 live skipped);
- invite tests: create/consume/reuse/expiry/malformed; HTTP invite route;
- `pnpm typecheck` passes;
- `onprem:init` tested locally and refuses overwrite.

Boundaries still open:

- Android client still uses SMS registration UI; no invite/runtime enrollment
  UI yet.
- No admin UI; invites are CLI-only.
- No device attestation in on-prem mode yet (Key Attestation follow-up).
- No Key Attestation, federation, Docker Compose packaging, HSM, or backup/
  restore automation.
- `auth-main` (AWS) remains for the hosted code path; on-prem uses a separate
  entrypoint.
