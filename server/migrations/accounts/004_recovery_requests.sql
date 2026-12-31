-- Delayed account recovery. Two unused recovery codes + the account phone are
-- required to start a 72-hour wait; a trusted active device can cancel. Claim
-- revokes devices/sessions and resets the account to pending so the normal
-- passkey/TOTP/recovery/device registration flow can enroll new factors.
CREATE TABLE IF NOT EXISTS recovery_requests (
  id              uuid PRIMARY KEY,
  account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  secret_hash     bytea NOT NULL,
  status          text NOT NULL CHECK (status IN ('pending', 'claimed', 'cancelled')),
  requested_at    timestamptz NOT NULL,
  not_before      timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  claimed_at      timestamptz,
  cancelled_at    timestamptz,
  CONSTRAINT recovery_requests_window CHECK (not_before > requested_at AND expires_at > not_before)
);

CREATE INDEX IF NOT EXISTS recovery_requests_pending
  ON recovery_requests (status, not_before, expires_at);

CREATE INDEX IF NOT EXISTS recovery_requests_account
  ON recovery_requests (account_id);

ALTER TABLE relay_drains DROP CONSTRAINT IF EXISTS relay_drains_reason;
ALTER TABLE relay_drains
  ADD CONSTRAINT relay_drains_reason
  CHECK (reason IN ('account.delete', 'device.revoke', 'device.revoke_all', 'recovery.reset'));
