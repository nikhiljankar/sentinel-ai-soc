-- Run as the migration owner in a dedicated sessions database.
-- Provision sentinel_browser_app as a restricted login through the credential provider first.
BEGIN;
CREATE SCHEMA sentinel_browser;
REVOKE ALL ON SCHEMA sentinel_browser FROM PUBLIC;
CREATE TABLE sentinel_browser.sessions (
    id_hash text PRIMARY KEY CHECK (id_hash ~ '^[a-f0-9]{64}$'),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 30000),
    expires_at timestamptz NOT NULL,
    idle_until timestamptz NOT NULL CHECK (idle_until <= expires_at)
);
CREATE INDEX ON sentinel_browser.sessions (idle_until);
REVOKE ALL ON sentinel_browser.sessions FROM PUBLIC;
GRANT USAGE ON SCHEMA sentinel_browser TO sentinel_browser_app;
GRANT SELECT, INSERT, DELETE, UPDATE (idle_until) ON sentinel_browser.sessions TO sentinel_browser_app;
COMMIT;
