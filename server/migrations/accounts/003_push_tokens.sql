-- Push tokens are provider credentials, not message data. They are encrypted
-- with the account KMS key and never logged. A token is removed on logout,
-- device revoke, account deletion or delivery failure (UNREGISTERED).
CREATE TABLE IF NOT EXISTS push_tokens (
  id                uuid PRIMARY KEY,
  account_id        uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id         uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  provider          text NOT NULL CHECK (provider IN ('fcm', 'apns')),
  token_enc         bytea NOT NULL,
  token_key_id      text NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (device_id)
);
