-- Cross-organization user addresses. The domain is the organization's own
-- public host (AUTH_RP_ID/well-known); localpart is unique per organization.
-- Existing phone-first accounts may remain without an address until assigned.

ALTER TABLE accounts
  ADD COLUMN IF NOT EXISTS localpart text;

ALTER TABLE registration_invites
  ADD COLUMN IF NOT EXISTS localpart text;

ALTER TABLE accounts
  ADD CONSTRAINT accounts_localpart_format
  CHECK (
    localpart IS NULL OR localpart ~ '^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$'
  );

ALTER TABLE registration_invites
  ADD CONSTRAINT registration_invites_localpart_format
  CHECK (
    localpart IS NULL OR localpart ~ '^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$'
  );

CREATE UNIQUE INDEX IF NOT EXISTS accounts_localpart_unique
  ON accounts (lower(localpart))
  WHERE localpart IS NOT NULL;
