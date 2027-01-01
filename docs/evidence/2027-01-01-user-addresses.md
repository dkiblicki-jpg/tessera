# User addresses and invite localparts — 2027-01-01

- `009_user_addresses.sql`:
  - `accounts.localpart` and `registration_invites.localpart`;
  - format checks for `[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]`;
  - case-insensitive unique index on `accounts.localpart`.
- `IdentityService.createInvite(localpart, ...)` validates/normalizes localpart
  and stores it on the invite; `redeemInvite` creates the account with that
  localpart and rejects an already-used address (`address_in_use`).
- Admin UI invitation form now requires a localpart; CLI `invite:create`
  requires `INVITE_LOCALPART` and prints it.
- Address format for federation is `localpart@<organization-domain>`; the domain
  is the organization's public auth/well-known host.

Validation:

- invite tests cover localpart creation/redemption, reuse, expiry and duplicate
  address rejection;
- HTTP/admin UI invite tests pass;
- server suite: **84 passed, 2 skipped (86)**; typecheck passes.

Still open:

- No address lookup/resolution API for federation.
- No address display in the Android app after registration/login.
- No remote-contact model yet; cross-org federation is not implemented.
- Existing phone-first accounts have no localpart until assigned.
