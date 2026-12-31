-- Optional encrypted user-facing labels for passkeys. Labels are account
-- metadata and are encrypted with the same KMS field-encryption service as
-- device names. They are never used for authentication.
ALTER TABLE webauthn_credentials
  ADD COLUMN IF NOT EXISTS label_enc bytea,
  ADD COLUMN IF NOT EXISTS label_key_id text;
