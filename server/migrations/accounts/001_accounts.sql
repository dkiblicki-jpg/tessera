-- Accounts DB. This schema contains auth metadata and PUBLIC device keys only.
-- There are deliberately no message, chat, contact, attachment or search tables.
-- The relay database (001_relay.sql) is a separate cluster and holds only
-- opaque envelopes.

CREATE TABLE IF NOT EXISTS accounts (
  id                  uuid PRIMARY KEY,
  phone_enc           bytea NOT NULL,
  phone_key_id        text NOT NULL,
  phone_hmac          bytea NOT NULL UNIQUE,
  status              text NOT NULL DEFAULT 'pending',
  created_at          timestamptz NOT NULL DEFAULT now(),
  activated_at        timestamptz,
  deleted_at          timestamptz,
  CONSTRAINT accounts_status
    CHECK (status IN ('pending', 'active', 'deleting', 'deleted'))
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id                  uuid PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  credential_id       bytea NOT NULL UNIQUE,
  public_key          bytea NOT NULL,
  sign_count          bigint NOT NULL DEFAULT 0,
  transports          jsonb NOT NULL DEFAULT '[]'::jsonb,
  aaguid              bytea,
  device_type         text,
  backed_up           boolean NOT NULL DEFAULT false,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_used_at        timestamptz
);

CREATE INDEX IF NOT EXISTS webauthn_credentials_account
  ON webauthn_credentials (account_id);

CREATE TABLE IF NOT EXISTS totp_secrets (
  account_id          uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  secret_enc          bytea NOT NULL,
  secret_key_id       text NOT NULL,
  confirmed_at        timestamptz,
  last_used_step      bigint,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id                  uuid PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash           text NOT NULL,
  used_at             timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS recovery_codes_account
  ON recovery_codes (account_id);

CREATE TABLE IF NOT EXISTS devices (
  id                  uuid PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  routing_id          bytea NOT NULL UNIQUE,
  signal_device_id    smallint NOT NULL CHECK (signal_device_id BETWEEN 1 AND 127),
  registration_id     integer NOT NULL CHECK (registration_id BETWEEN 1 AND 16383),
  identity_key_pub    bytea NOT NULL,
  dpop_key_jwk        jsonb NOT NULL,
  dpop_thumbprint     text NOT NULL,
  platform            text NOT NULL CHECK (platform IN ('android', 'ios')),
  device_name_enc     bytea,
  device_name_key_id  text,
  status              text NOT NULL DEFAULT 'pending',
  trusted_at          timestamptz,
  last_seen_at        timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  revoked_at          timestamptz,
  CONSTRAINT devices_status CHECK (status IN ('pending', 'active', 'revoked')),
  UNIQUE (account_id, signal_device_id)
);

CREATE INDEX IF NOT EXISTS devices_account
  ON devices (account_id);

CREATE TABLE IF NOT EXISTS device_prekeys (
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind                text NOT NULL CHECK (kind IN ('otk', 'signed', 'kyber')),
  key_id              integer NOT NULL,
  public_key          bytea NOT NULL,
  signature           bytea,
  uploaded_at         timestamptz NOT NULL DEFAULT now(),
  consumed_at         timestamptz,
  PRIMARY KEY (device_id, kind, key_id)
);

CREATE TABLE IF NOT EXISTS sms_challenges (
  id                  uuid PRIMARY KEY,
  phone_enc           bytea NOT NULL,
  phone_key_id        text NOT NULL,
  phone_hmac          bytea NOT NULL,
  code_hmac           bytea NOT NULL,
  attempts            integer NOT NULL DEFAULT 0,
  expires_at          timestamptz NOT NULL,
  consumed_at         timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT sms_challenges_attempts CHECK (attempts >= 0)
);

CREATE INDEX IF NOT EXISTS sms_challenges_expiry
  ON sms_challenges (expires_at);

CREATE TABLE IF NOT EXISTS auth_challenges (
  id                  uuid PRIMARY KEY,
  purpose             text NOT NULL,
  account_id          uuid REFERENCES accounts(id) ON DELETE CASCADE,
  challenge           text NOT NULL,
  data                jsonb NOT NULL DEFAULT '{}'::jsonb,
  expires_at          timestamptz NOT NULL,
  consumed_at         timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT auth_challenges_purpose CHECK (
    purpose IN ('passkey_register', 'passkey_login', 'step_up')
  )
);

CREATE TABLE IF NOT EXISTS flow_tickets (
  token_hash          bytea PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  purpose             text NOT NULL CHECK (purpose IN ('register', 'login', 'recovery')),
  expires_at          timestamptz NOT NULL,
  consumed_at         timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS refresh_sessions (
  id                  uuid PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  family_id           uuid NOT NULL,
  token_hash          bytea NOT NULL UNIQUE,
  dpop_thumbprint     text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL,
  used_at             timestamptz,
  revoked_at          timestamptz
);

CREATE INDEX IF NOT EXISTS refresh_sessions_family
  ON refresh_sessions (family_id);

CREATE TABLE IF NOT EXISTS step_up_grants (
  jti                 text PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  action              text NOT NULL,
  expires_at          timestamptz NOT NULL,
  used_at             timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
  id                  bigserial PRIMARY KEY,
  occurred_at         timestamptz NOT NULL DEFAULT now(),
  event_type          text NOT NULL,
  account_id          uuid,
  actor_device_id     uuid,
  outcome             text NOT NULL,
  metadata            jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key_hash            bytea NOT NULL,
  window_start        timestamptz NOT NULL,
  counter             integer NOT NULL,
  expires_at          timestamptz NOT NULL,
  PRIMARY KEY (key_hash, window_start)
);

-- Auth service also needs short-lived DPoP proof replay protection. It must not
-- share the relay's database.
CREATE TABLE IF NOT EXISTS dpop_replays (
  thumbprint            text NOT NULL,
  jti                   text NOT NULL,
  expires_at            timestamptz NOT NULL,
  PRIMARY KEY (thumbprint, jti)
);

CREATE INDEX IF NOT EXISTS dpop_replays_expiry
  ON dpop_replays (expires_at);
