-- Transactional outbox for relay envelope deletion. Routing ids are opaque
-- device identifiers, contain no message content, and rows are removed after
-- successful drain. This closes the "auth deleted but envelopes remain until
-- TTL" gap for account/device revocation.
CREATE TABLE IF NOT EXISTS relay_drains (
  id                uuid PRIMARY KEY,
  routing_ids       jsonb NOT NULL,
  reason            text NOT NULL,
  attempts          integer NOT NULL DEFAULT 0,
  next_attempt_at   timestamptz NOT NULL DEFAULT now(),
  completed_at      timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT relay_drains_routing_ids_nonempty
    CHECK (jsonb_typeof(routing_ids) = 'array' AND jsonb_array_length(routing_ids) > 0),
  CONSTRAINT relay_drains_reason
    CHECK (reason IN ('account.delete', 'device.revoke', 'device.revoke_all'))
);

CREATE INDEX IF NOT EXISTS relay_drains_pending
  ON relay_drains (next_attempt_at)
  WHERE completed_at IS NULL;
