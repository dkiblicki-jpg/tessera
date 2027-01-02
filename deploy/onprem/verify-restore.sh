#!/bin/sh
set -eu
cd "$(dirname "$0")"
POSTGRES_USER=$(sed -n 's/^POSTGRES_USER=//p' ./.env | tail -n 1)
: "${POSTGRES_USER:?POSTGRES_USER is missing from .env}"

dump=${1:?usage: verify-restore.sh ACCOUNTS_BACKUP_FILE}
db="tessera_restore_check_$$"
cleanup() {
  docker compose exec -T postgres-accounts dropdb -U "$POSTGRES_USER" --if-exists "$db" >/dev/null
}
trap cleanup EXIT

docker compose exec -T postgres-accounts createdb -U "$POSTGRES_USER" "$db"
docker compose exec -T postgres-accounts \
  pg_restore -U "$POSTGRES_USER" -d "$db" --no-owner --no-privileges < "$dump"
tables=$(docker compose exec -T postgres-accounts \
  psql -U "$POSTGRES_USER" -d "$db" -Atc \
  "select count(*) from information_schema.tables where table_schema='public'")
admins=$(docker compose exec -T postgres-accounts \
  psql -U "$POSTGRES_USER" -d "$db" -Atc \
  "select count(*) from admin_users")
printf 'restore verified: %s public tables, %s admin users\n' "$tables" "$admins"
