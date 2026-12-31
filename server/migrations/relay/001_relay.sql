-- Relay database. This schema intentionally contains no account, sender, chat,
-- message-content, attachment, contact or search tables. Envelopes are opaque
-- ciphertext with a hard 7-day ceiling and are deleted after ack or expiry.

CREATE TABLE IF NOT EXISTS offline_envelopes (
  id                    uuid PRIMARY KEY,
  recipient_routing_id  bytea NOT NULL,
  ciphertext            bytea NOT NULL,
  size                  integer NOT NULL,
  created_at            timestamptz NOT NULL,
  expires_at            timestamptz NOT NULL,
  ack_state             text NOT NULL DEFAULT 'pending',
  CONSTRAINT offline_envelopes_size_matches_ciphertext
    CHECK (size = octet_length(ciphertext)),
  CONSTRAINT offline_envelopes_size_bounds
    CHECK (size > 0 AND size <= 1048576),
  CONSTRAINT offline_envelopes_ack_state
    CHECK (ack_state IN ('pending', 'acked')),
  CONSTRAINT offline_envelopes_ttl_positive
    CHECK (expires_at > created_at),
  CONSTRAINT offline_envelopes_ttl_ceiling
    CHECK (expires_at <= created_at + interval '7 days')
);

-- Operational index only. It does not index content and is not a search
-- facility. It is required to fetch/delete a device's pending envelopes.
CREATE INDEX IF NOT EXISTS offline_envelopes_route_expiry
  ON offline_envelopes (recipient_routing_id, expires_at);

-- DPoP proof replay protection. This table contains no message content and no
-- user identifiers; entries expire within minutes. It lives in the same
-- ephemeral cluster because losing it only forces clients to obtain a fresh
-- proof/token, and because it must not create a durable auth trail.
CREATE TABLE IF NOT EXISTS dpop_replays (
  thumbprint            text NOT NULL,
  jti                   text NOT NULL,
  expires_at            timestamptz NOT NULL,
  PRIMARY KEY (thumbprint, jti)
);

CREATE INDEX IF NOT EXISTS dpop_replays_expiry
  ON dpop_replays (expires_at);
