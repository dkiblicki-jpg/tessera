-- Short-lived anti-abuse buckets. Keys are SHA-256 of scope+device id (no
-- account/phone/contact data). Rows expire with the window and are swept.
CREATE TABLE IF NOT EXISTS relay_rate_limits (
  bucket            text PRIMARY KEY,
  window_started_at timestamptz NOT NULL,
  expires_at        timestamptz NOT NULL,
  count             integer NOT NULL CHECK (count > 0)
);
CREATE INDEX IF NOT EXISTS relay_rate_limits_expires_idx
  ON relay_rate_limits (expires_at);
