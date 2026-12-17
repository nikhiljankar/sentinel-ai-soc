#!/bin/sh
set -eu

export PGPASSWORD="${POSTGRES_PASSWORD}"

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=ON_ERROR_STOP=1 \
  --set=db_name="$POSTGRES_DB" \
  --set=owner_password="${SENTINEL_OWNER_PASSWORD:-sentinel_owner_dev_pw}" \
  --set=app_password="${SENTINEL_APP_PASSWORD:-sentinel_app_dev_pw}" <<'SQL'
\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_owner') THEN
    CREATE ROLE sentinel_owner NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    CREATE ROLE sentinel_app NOLOGIN;
  END IF;
END
$$;

ALTER ROLE sentinel_owner
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT
  PASSWORD :'owner_password';

ALTER ROLE sentinel_app
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT
  PASSWORD :'app_password';

GRANT CONNECT ON DATABASE :"db_name" TO sentinel_owner;
GRANT CONNECT ON DATABASE :"db_name" TO sentinel_app;
GRANT USAGE ON SCHEMA public TO sentinel_owner;
GRANT CREATE ON SCHEMA public TO sentinel_owner;
GRANT USAGE ON SCHEMA public TO sentinel_app;
REVOKE TEMPORARY ON DATABASE :"db_name" FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE :"db_name" FROM sentinel_app;
SQL
