BEGIN;

SET LOCAL ROLE sentinel_owner;

CREATE FUNCTION public.sentinel_bound_collector_metadata()
RETURNS TABLE (
    tenant_id text,
    key_id text,
    workload_id text,
    public_key bytea,
    key_status text,
    not_before text,
    expires_at text,
    source_id text,
    source_instance_id text,
    source_product text,
    source_product_version text,
    connector_id text,
    workload_status text
)
LANGUAGE sql
SECURITY DEFINER
SET search_path TO pg_catalog, public, pg_temp
AS $function$
    SELECT
        k.tenant_id::text,
        k.key_id::text,
        k.workload_id::text,
        k.public_key,
        k.status::text,
        k.not_before::text,
        k.expires_at::text,
        w.source_id::text,
        w.source_instance_id::text,
        w.source_product::text,
        w.source_product_version::text,
        w.connector_id::text,
        w.status::text

    FROM public.sentinel_collector_context() AS c

    JOIN public.event_workload_keys AS k
      ON k.tenant_id = c.tenant_id
     AND k.key_id = c.workload_key_id
     AND k.workload_id = c.workload_id

    JOIN public.event_workloads AS w
      ON w.tenant_id = k.tenant_id
     AND w.workload_id = k.workload_id

    JOIN public.tenants AS t
      ON t.id = k.tenant_id

    WHERE k.status = 'active'
      AND w.status = 'active'
      AND t.status = 'active'
      AND k.not_before::timestamptz <= clock_timestamp()
      AND k.expires_at::timestamptz > clock_timestamp();
$function$;

REVOKE ALL ON FUNCTION
    public.sentinel_bound_collector_metadata()
    FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
    public.sentinel_bound_collector_metadata()
    TO sentinel_app;

RESET ROLE;

SET LOCAL ROLE sentinel_app;

DO $test$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.sentinel_bound_collector_metadata()
    ) THEN
        RAISE EXCEPTION
            'Metadata exposed without verified collector context';
    END IF;

    IF has_table_privilege(
        current_user,
        'public.event_workload_keys',
        'SELECT'
    ) THEN
        RAISE EXCEPTION
            'Unexpected direct credential table access';
    END IF;

    RAISE NOTICE
        'Unbound collector metadata access denied: PASS';
END;
$test$;

COMMIT;
