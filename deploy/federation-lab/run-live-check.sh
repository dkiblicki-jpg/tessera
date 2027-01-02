#!/bin/sh
set -eu
cd "$(dirname "$0")"

docker compose up -d
# Compose healthchecks need a few seconds after the first start.
sleep 10

docker compose exec -T postgres-a psql -U tessera -d tessera_accounts < seed/accounts-a.sql
docker compose exec -T postgres-b psql -U tessera -d tessera_accounts < seed/accounts-b.sql

docker compose exec -T auth-a node --import tsx scripts/federation-peer.ts add b.tessera.test >/dev/null
docker compose exec -T auth-b node --import tsx scripts/federation-peer.ts add a.tessera.test >/dev/null

docker compose exec -T auth-a node --import tsx scripts/federation-resolve.ts b.tessera.test bob
docker compose exec -T auth-b node --import tsx scripts/federation-resolve.ts a.tessera.test alice

# A blocked peer must fail; the output check avoids relying on Compose's exec
# exit-code propagation for this diagnostic script.
blocked=$(docker compose exec -T auth-b node --import tsx scripts/federation-peer.ts block a.tessera.test >/dev/null 2>&1; docker compose exec -T auth-a node --import tsx scripts/federation-resolve.ts b.tessera.test bob 2>&1 || true)
if printf '%s' "$blocked" | grep -q 'federation_resolve_failed'; then
  echo "blocked peer rejected as expected"
else
  echo "ERROR: blocked peer was not rejected" >&2
  exit 1
fi
docker compose exec -T auth-b node --import tsx scripts/federation-peer.ts allow a.tessera.test >/dev/null
