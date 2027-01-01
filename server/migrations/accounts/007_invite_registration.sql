-- Invite-only onboarding for self-hosted organizations without SMS.
-- Phone remains optional; SMS recovery is unavailable for invite-created
-- accounts until an organization configures a phone provider.

ALTER TABLE accounts
  ALTER COLUMN phone_enc DROP NOT NULL,
  ALTER COLUMN phone_key_id DROP NOT NULL,
  ALTER COLUMN phone_hmac DROP NOT NULL;

CREATE TABLE IF NOT EXISTS registration_invites (
  id                  uuid PRIMARY KEY,
  code_hash           bytea NOT NULL UNIQUE,
  expires_at          timestamptz NOT NULL,
  consumed_at         timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registration_invites_expiry
  ON registration_invites (expires_at);
