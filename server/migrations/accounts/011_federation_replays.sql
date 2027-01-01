-- One-shot federation request JTIs. Only a SHA-256 hash is stored.
CREATE TABLE IF NOT EXISTS federation_replays (
  jti_hash        bytea PRIMARY KEY,
  expires_at      timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS federation_replays_expiry
  ON federation_replays (expires_at);
