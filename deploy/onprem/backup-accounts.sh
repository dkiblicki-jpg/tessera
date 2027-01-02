#!/bin/sh
set -eu
cd "$(dirname "$0")"
POSTGRES_USER=$(sed -n 's/^POSTGRES_USER=//p' ./.env | tail -n 1)
: "${POSTGRES_USER:?POSTGRES_USER is missing from .env}"

out=${1:?usage: backup-accounts.sh OUTPUT_FILE}
umask 077
mkdir -p "$(dirname "$out")"
docker compose exec -T postgres-accounts \
  pg_dump -U "$POSTGRES_USER" -d tessera_accounts \
  --format=custom --no-owner --no-privileges > "$out"
printf 'accounts backup written to %s\n' "$out"
