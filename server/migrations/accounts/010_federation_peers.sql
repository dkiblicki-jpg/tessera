-- Federation v1 allowlist. Discovery metadata is fetched from the peer's
-- well-known endpoint; only explicitly allowed peers may be used for future
-- prekey/envelope/receipt exchange.

CREATE TABLE IF NOT EXISTS federation_peers (
  domain          text PRIMARY KEY,
  endpoint        text NOT NULL,
  server_keys     jsonb NOT NULL,
  allowed         boolean NOT NULL DEFAULT true,
  discovered_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz,
  last_error      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
