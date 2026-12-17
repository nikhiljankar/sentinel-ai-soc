BEGIN;

SET LOCAL lock_timeout = '5s';

DO $repair$
DECLARE
    item record;
BEGIN
    IF current_database() <> 'sentinel_dev' THEN
        RAISE EXCEPTION 'Unexpected database';
    END IF;

    IF (
        SELECT system_identifier::text
        FROM pg_control_system()
    ) <> '7708466967597445160' THEN
        RAISE EXCEPTION 'Unexpected PostgreSQL cluster';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'sentinel_app'
          AND (rolsuper OR rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Unsafe application role';
    END IF;

    FOR item IN
        SELECT * FROM (VALUES
            ('tenants', 'SELECT'),
            ('security_events', 'SELECT'),
            ('security_events', 'INSERT'),
            ('raw_event_payloads', 'SELECT'),
            ('raw_event_payloads', 'INSERT'),
            ('event_outbox', 'SELECT'),
            ('event_outbox', 'INSERT'),
            ('event_outbox_history', 'SELECT'),
            ('event_outbox_history', 'INSERT'),
            ('event_outbox_identities', 'SELECT'),
            ('event_outbox_identities', 'INSERT'),
            ('correlation_outbox', 'SELECT'),
            ('correlation_outbox', 'INSERT'),
            ('correlation_outbox_history', 'SELECT'),
            ('correlation_outbox_history', 'INSERT'),
            ('correlation_outbox_identities', 'SELECT'),
            ('correlation_outbox_identities', 'INSERT'),
            ('audit_events', 'INSERT'),
            ('detection_alerts', 'SELECT'),
            ('detection_alerts', 'INSERT'),
            ('detection_alert_transitions', 'SELECT'),
            ('detection_alert_transitions', 'INSERT'),
            ('detection_alert_findings', 'SELECT'),
            ('detection_alert_findings', 'INSERT'),
            ('findings', 'SELECT'),
            ('findings', 'INSERT'),
            ('finding_transitions', 'INSERT')
        ) AS permissions(table_name, operation)
    LOOP

        IF NOT EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = item.table_name
              AND c.relrowsecurity
              AND c.relforcerowsecurity
              AND NOT pg_has_role(
                  'sentinel_app', c.relowner, 'MEMBER'
              )
        ) THEN
            RAISE EXCEPTION
                'Unsafe RLS or ownership: %',
                item.table_name;
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'public'
              AND tablename = item.table_name
              AND policyname =
                  'collector_' || lower(item.operation)
              AND cmd = item.operation
              AND 'sentinel_app' = ANY(roles)
        ) THEN
            RAISE EXCEPTION
                'Missing collector policy: % %',
                item.table_name, item.operation;
        END IF;

        EXECUTE format(
            'GRANT %s ON TABLE public.%I TO sentinel_app',
            item.operation,
            item.table_name
        );

        RAISE NOTICE 'Authorized: % %',
            item.operation, item.table_name;

    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'raw_event_payloads'
          AND policyname = 'collector_update'
          AND cmd = 'UPDATE'
          AND with_check = 'false'
          AND 'sentinel_app' = ANY(roles)
    ) THEN
        RAISE EXCEPTION 'Evidence lock policy missing';
    END IF;

END;
$repair$;

GRANT UPDATE (evidence_id)
ON public.raw_event_payloads
TO sentinel_app;

SET LOCAL ROLE sentinel_app;

DO $verify$
DECLARE
    relation text;
    visible bigint;
BEGIN
    FOREACH relation IN ARRAY ARRAY[
        'tenants',
        'security_events',
        'raw_event_payloads',
        'event_outbox',
        'event_outbox_history',
        'event_outbox_identities',
        'correlation_outbox',
        'correlation_outbox_history',
        'correlation_outbox_identities',
        'detection_alerts',
        'detection_alert_transitions',
        'detection_alert_findings',
        'findings'
    ]
    LOOP
        EXECUTE format(
            'SELECT count(*) FROM public.%I',
            relation
        ) INTO visible;

        IF visible <> 0 THEN
            RAISE EXCEPTION
                'Unbound role sees data in %',
                relation;
        END IF;

        RAISE NOTICE
            'Unbound access isolated: %', relation;
    END LOOP;

    IF has_table_privilege(
        current_user,
        'public.event_workload_keys',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'Credential table exposed';
    END IF;

    IF has_table_privilege(
        current_user,
        'public.event_workload_nonces',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'Nonce table exposed';
    END IF;

    RAISE NOTICE 'Credential isolation: PASS';

END;
$verify$;

RESET ROLE;

COMMIT;

