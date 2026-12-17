-- Create the sentinel_owner role (for migrations only)
CREATE ROLE sentinel_owner WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    CONNECTION LIMIT -1;

-- Create the sentinel_app role (for API and worker connections)
CREATE ROLE sentinel_app WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    CONNECTION LIMIT -1;

-- Grant sentinel_app to connect to the sentinel database
GRANT CONNECT ON DATABASE sentinel TO sentinel_app;

-- Grant usage on the public schema to sentinel_app
GRANT USAGE ON SCHEMA public TO sentinel_app;

-- Grant SELECT on all existing tables to sentinel_app
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_app;

-- Grant default privileges for future tables
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO sentinel_app;

-- Note: RLS policies will be added via migrations by sentinel_owner