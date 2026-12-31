-- Short-lived replay cache for one-shot device attestation tokens.
-- Only a SHA-256 hash of the token is stored; no token, device id, account id
-- or verdict is persisted here. The verifier remains the source of truth.
CREATE TABLE IF NOT EXISTS attestation_replays (
  token_hash bytea PRIMARY KEY,
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS attestation_replays_expiry
  ON attestation_replays (expires_at);
