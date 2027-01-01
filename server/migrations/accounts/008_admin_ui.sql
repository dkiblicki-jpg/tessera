-- Organization-local admin web UI. Separate from end-user passkey/TOTP auth:
-- admin credentials are password (Argon2id) + TOTP and local sessions.

CREATE TABLE IF NOT EXISTS admin_users (
  id                  uuid PRIMARY KEY,
  username            text NOT NULL UNIQUE,
  password_hash       text NOT NULL,
  totp_secret_enc     bytea NOT NULL,
  totp_secret_key_id  text NOT NULL,
  totp_last_step      bigint,
  created_at          timestamptz NOT NULL DEFAULT now(),
  disabled_at         timestamptz
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id                  uuid PRIMARY KEY,
  admin_id            uuid NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  session_hash        bytea NOT NULL UNIQUE,
  csrf_token          text NOT NULL,
  expires_at          timestamptz NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at        timestamptz,
  revoked_at          timestamptz
);

CREATE INDEX IF NOT EXISTS admin_sessions_admin
  ON admin_sessions (admin_id);

CREATE INDEX IF NOT EXISTS admin_sessions_expiry
  ON admin_sessions (expires_at);
