\set ON_ERROR_STOP on

-- Run once, as the bootstrap/database administrator.
-- psql -v db_name=sentinel_dev -f infra/postgres/ownership-correction.sql
-- This script only transfers public application objects currently owned by
-- sentinel_dev. It does not use REASSIGN OWNED or touch unrelated databases.

SELECT format(
         'ALTER TABLE public.%I OWNER TO sentinel_owner;',
         c.relname
       )
FROM pg_class c
JOIN pg_namespace n ON n.oid=c.relnamespace
JOIN pg_roles owner_role ON owner_role.oid=c.relowner
WHERE n.nspname='public'
  AND owner_role.rolname='sentinel_dev'
  AND c.relkind IN ('r','p')
ORDER BY c.relname
\gexec

SELECT format(
         'ALTER SEQUENCE public.%I OWNER TO sentinel_owner;',
         c.relname
       )
FROM pg_class c
JOIN pg_namespace n ON n.oid=c.relnamespace
JOIN pg_roles owner_role ON owner_role.oid=c.relowner
WHERE n.nspname='public'
  AND owner_role.rolname='sentinel_dev'
  AND c.relkind='S'
ORDER BY c.relname
\gexec

SELECT format(
         'ALTER FUNCTION %s OWNER TO sentinel_owner;',
         p.oid::regprocedure
       )
FROM pg_proc p
JOIN pg_namespace n ON n.oid=p.pronamespace
JOIN pg_roles owner_role ON owner_role.oid=p.proowner
WHERE n.nspname='public'
  AND owner_role.rolname='sentinel_dev'
ORDER BY p.proname
\gexec

ALTER ROLE sentinel_owner NOINHERIT;
ALTER ROLE sentinel_app NOINHERIT;
REVOKE TEMPORARY ON DATABASE :"db_name" FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE :"db_name" FROM sentinel_app;
