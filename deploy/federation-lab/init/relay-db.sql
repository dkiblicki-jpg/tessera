-- Each lab organization has a PostgreSQL 18 cluster for its account and
-- relay databases. The official image creates tessera_accounts; this creates
-- the separate relay database used by the relay service.
CREATE DATABASE tessera_relay OWNER tessera;
