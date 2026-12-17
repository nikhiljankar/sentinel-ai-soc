"""Purpose-scoped PostgreSQL authorization for verified collector requests."""

# Only relations used by signed ingestion and its inline detection path.
_INGEST_ACCESS = {
    "tenants": ("SELECT",),
    "event_workloads": ("SELECT",),
    "event_workload_keys": ("SELECT",),
    "security_events": ("SELECT", "INSERT"),
    "raw_event_payloads": ("SELECT", "INSERT", "UPDATE"),
    "event_outbox": ("SELECT", "INSERT"),
    "event_outbox_history": ("SELECT", "INSERT"),
    "event_outbox_identities": ("SELECT", "INSERT"),
    "correlation_outbox": ("SELECT", "INSERT"),
    "correlation_outbox_history": ("SELECT", "INSERT"),
    "correlation_outbox_identities": ("SELECT", "INSERT"),
    "audit_events": ("INSERT",),
    "detection_alerts": ("SELECT", "INSERT"),
    "detection_alert_transitions": ("SELECT", "INSERT"),
    "detection_alert_findings": ("SELECT", "INSERT"),
    "findings": ("SELECT", "INSERT"),
    "finding_transitions": ("INSERT",),
}


def install_workload_context(connection, quote):
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema_name, owner_name = connection.execute(
        "SELECT current_schema(),current_user"
    ).fetchone()
    if owner_name == "sentinel_app":
        raise RuntimeError("collector authorization must be installed by the migration owner")
    schema, owner = quote(schema_name), quote(owner_name)
    crypto_schema = quote(connection.execute("""SELECT n.nspname FROM pg_extension e
        JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pgcrypto'""").fetchone()[0])
    path = f"SET search_path=pg_catalog,{schema},pg_temp"
    connection.execute("""CREATE TABLE workload_ingest_context (
        nonce text PRIMARY KEY, backend_pid integer NOT NULL, transaction_id xid8 NOT NULL,
        bound_tenant text NOT NULL, workload_id text NOT NULL, workload_key_id text NOT NULL,
        expires_at timestamptz NOT NULL, UNIQUE(backend_pid,transaction_id)
    )""")
    connection.execute("CREATE INDEX idx_workload_context_expiry ON workload_ingest_context(expires_at)")
    connection.execute("REVOKE ALL ON workload_ingest_context FROM PUBLIC,sentinel_app")

    # FORCE RLS remains enabled. Only the owner of the two fixed-path functions
    # can resolve workload credentials before a tenant assertion exists.
    for table in ("event_workload_keys", "event_workloads"):
        connection.execute(f"CREATE POLICY collector_bootstrap_owner ON {table} FOR SELECT TO {owner} USING (true)")
        connection.execute(f"""CREATE POLICY collector_lock_owner ON {table} FOR UPDATE TO {owner}
            USING (true) WITH CHECK (false)""")

    credential = """
        FROM event_workload_keys k JOIN event_workloads w USING (tenant_id,workload_id)
        JOIN tenants t ON t.id=k.tenant_id
        WHERE k.tenant_id=p_tenant AND k.key_id=p_workload_key
          AND k.status='active' AND w.status='active' AND t.status='active'
          AND k.not_before::timestamptz <= clock_timestamp()
          AND k.expires_at::timestamptz > clock_timestamp()
    """
    connection.execute(f"""CREATE FUNCTION sentinel_lookup_collector_key(p_tenant text,p_workload_key text)
        RETURNS TABLE(workload_id text,public_key bytea)
        LANGUAGE sql SECURITY DEFINER {path} AS $body$
          SELECT k.workload_id,k.public_key {credential}
            AND length(p_tenant) BETWEEN 1 AND 200 AND p_workload_key ~ '^wlk_[0-9a-f]{{32}}$'
        $body$""")
    connection.execute(f"""CREATE FUNCTION sentinel_bind_collector_context(
          p_tenant text,p_workload text,p_workload_key text,p_digest text,
          p_expiry bigint,p_nonce text,p_signer text,p_signature text
        ) RETURNS void LANGUAGE plpgsql SECURITY DEFINER {path} AS $body$
        DECLARE
          signing_key text;
          payload text;
          current_epoch bigint := extract(epoch FROM clock_timestamp())::bigint;
        BEGIN
          IF p_tenant IS NULL OR length(p_tenant) NOT BETWEEN 1 AND 200 OR strpos(p_tenant,chr(10))>0
             OR p_workload IS NULL OR length(p_workload) NOT BETWEEN 1 AND 200 OR strpos(p_workload,chr(10))>0
             OR p_workload_key IS NULL OR p_workload_key !~ '^wlk_[0-9a-f]{{32}}$'
             OR p_digest IS NULL OR p_digest !~ '^[0-9a-f]{{64}}$'
             OR p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{{32}}$'
             OR p_signer IS NULL OR length(p_signer) NOT BETWEEN 1 AND 128 OR strpos(p_signer,chr(10))>0
             OR p_signature IS NULL OR p_signature !~ '^[0-9a-f]{{64}}$'
             OR p_expiry IS NULL OR p_expiry <= current_epoch OR p_expiry > current_epoch+60
             OR sentinel_current_tenant_context() IS NOT NULL THEN
            RAISE EXCEPTION 'unauthorized collector context' USING ERRCODE='42501';
          END IF;
          SELECT secret_hex INTO signing_key FROM tenant_context_keys
           WHERE key_id=p_signer AND active AND not_before<=clock_timestamp()
             AND (expires_at IS NULL OR expires_at>clock_timestamp());
          payload='SENTINEL-COLLECTOR-ASSERTION-V1'||chr(10)||p_tenant||chr(10)||
            p_workload||chr(10)||p_workload_key||chr(10)||p_digest||chr(10)||
            p_expiry::text||chr(10)||p_nonce||chr(10)||p_signer;
          IF signing_key IS NULL OR p_signature IS DISTINCT FROM
             encode({crypto_schema}.hmac(convert_to(payload,'UTF8'),decode(signing_key,'hex'),'sha256'),'hex') THEN
            RAISE EXCEPTION 'unauthorized collector context' USING ERRCODE='42501';
          END IF;
          PERFORM 1 {credential}
            AND k.workload_id=p_workload AND encode(sha256(k.public_key),'hex')=p_digest
          FOR SHARE OF k,w;
          IF NOT FOUND OR EXISTS (SELECT 1 FROM workload_ingest_context c
              WHERE c.backend_pid=pg_backend_pid() AND c.transaction_id=pg_current_xact_id()) THEN
            RAISE EXCEPTION 'unauthorized collector context' USING ERRCODE='42501';
          END IF;
          DELETE FROM workload_ingest_context WHERE expires_at<=clock_timestamp();
          INSERT INTO workload_ingest_context
            VALUES(p_nonce,pg_backend_pid(),pg_current_xact_id(),p_tenant,p_workload,p_workload_key,to_timestamp(p_expiry))
            ON CONFLICT DO NOTHING;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'unauthorized collector context' USING ERRCODE='42501';
          END IF;
        END;
        $body$""")
    connection.execute(f"""CREATE FUNCTION sentinel_collector_context()
        RETURNS TABLE(tenant_id text,workload_id text,workload_key_id text)
        LANGUAGE sql SECURITY DEFINER {path} AS $body$
          SELECT c.bound_tenant,c.workload_id,c.workload_key_id FROM workload_ingest_context c
          WHERE c.backend_pid=pg_backend_pid() AND c.transaction_id=pg_current_xact_id_if_assigned()
            AND c.expires_at>statement_timestamp() AND sentinel_current_tenant_context() IS NULL
        $body$""")
    connection.execute(f"""CREATE POLICY collector_nonce_owner ON event_workload_nonces
        TO {owner} USING (EXISTS (SELECT 1 FROM sentinel_collector_context() c
             WHERE c.tenant_id=event_workload_nonces.tenant_id AND c.workload_key_id=event_workload_nonces.key_id))""")
    connection.execute(f"""CREATE FUNCTION sentinel_accept_collector_nonce(p_nonce text)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER {path} AS $body$
        DECLARE
          context record;
          now_text text := to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
        BEGIN
          SELECT * INTO context FROM sentinel_collector_context();
          IF NOT FOUND OR p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{{32}}$' THEN
            RAISE EXCEPTION 'unauthorized collector nonce' USING ERRCODE='42501';
          END IF;
          DELETE FROM event_workload_nonces WHERE tenant_id=context.tenant_id
            AND key_id=context.workload_key_id AND expires_at<=now_text;
          INSERT INTO event_workload_nonces(tenant_id,key_id,nonce,expires_at)
          VALUES(context.tenant_id,context.workload_key_id,p_nonce,
                 to_char((clock_timestamp()+interval '10 minutes') AT TIME ZONE 'UTC',
                         'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
          ON CONFLICT DO NOTHING;
          RETURN FOUND;
        END;
        $body$""")

    for function in (
        "sentinel_lookup_collector_key(text,text)",
        "sentinel_bind_collector_context(text,text,text,text,bigint,text,text,text)",
        "sentinel_collector_context()",
        "sentinel_accept_collector_nonce(text)",
    ):
        connection.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
        connection.execute(f"GRANT EXECUTE ON FUNCTION {function} TO sentinel_app")

    for table, commands in _INGEST_ACCESS.items():
        column = "id" if table == "tenants" else "tenant_id"
        predicate = f"c.tenant_id={table}.{column}"
        if table == "event_workload_keys":
            predicate += f" AND c.workload_key_id={table}.key_id"
        if table in ("event_workload_keys", "event_workloads", "security_events"):
            predicate += f" AND c.workload_id={table}.workload_id"
        for command in commands:
            scope = predicate
            if table == "raw_event_payloads" and command != "INSERT":
                scope += """ AND EXISTS (SELECT 1 FROM security_events e
                    WHERE e.tenant_id=c.tenant_id AND e.workload_id=c.workload_id
                      AND e.raw_payload_ref=raw_event_payloads.evidence_id)"""
            if table == "finding_transitions":
                scope += " AND finding_transitions.from_status IS NULL AND finding_transitions.to_status='new'"
                scope += " AND finding_transitions.actor_type='system'"
            if table == "audit_events":
                scope += """ AND (audit_events.actor_type='system' OR
                    (audit_events.actor_type='workload' AND audit_events.actor_id=c.workload_id))"""
            check = f"EXISTS (SELECT 1 FROM sentinel_collector_context() c WHERE {scope})"
            clauses = f"USING ({check})" if command != "INSERT" else ""
            if command != "SELECT":
                # PostgreSQL uses the UPDATE policy for the evidence row lock.
                # A collector can lock a row for a finding but cannot update it.
                clauses += f" WITH CHECK ({'false' if command == 'UPDATE' else check})"
            # The owner runs the existing hardened outbox identity triggers.
            connection.execute(f"""CREATE POLICY collector_{command.lower()} ON {table}
                FOR {command} TO sentinel_app,{owner} {clauses}""")


def install_bound_collector_metadata(connection, quote):
    """Expose metadata only for the collector bound to this transaction.

    Event ingestion rechecks key and workload status after binding the
    collector context. The app role cannot read event_workload_keys directly,
    so this fixed-path SECURITY DEFINER function returns at most the one key
    bound by sentinel_bind_collector_context() in the current transaction.
    It replaces the hand-applied backend/database/collector_metadata.sql.
    """
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema_name, owner_name = connection.execute(
        "SELECT current_schema(),current_user"
    ).fetchone()
    if owner_name == "sentinel_app":
        raise RuntimeError("collector metadata must be installed by the migration owner")
    path = f"SET search_path=pg_catalog,{quote(schema_name)},pg_temp"
    connection.execute(f"""CREATE OR REPLACE FUNCTION sentinel_bound_collector_metadata()
        RETURNS TABLE(tenant_id text,key_id text,workload_id text,public_key bytea,
                      key_status text,not_before text,expires_at text,source_id text,
                      source_instance_id text,source_product text,
                      source_product_version text,connector_id text,workload_status text)
        LANGUAGE sql SECURITY DEFINER {path} AS $body$
          SELECT k.tenant_id::text,k.key_id::text,k.workload_id::text,k.public_key,
                 k.status::text,k.not_before::text,k.expires_at::text,
                 w.source_id::text,w.source_instance_id::text,w.source_product::text,
                 w.source_product_version::text,w.connector_id::text,w.status::text
          FROM sentinel_collector_context() c
          JOIN event_workload_keys k
            ON k.tenant_id=c.tenant_id AND k.key_id=c.workload_key_id
           AND k.workload_id=c.workload_id
          JOIN event_workloads w ON w.tenant_id=k.tenant_id AND w.workload_id=k.workload_id
          JOIN tenants t ON t.id=k.tenant_id
          WHERE k.status='active' AND w.status='active' AND t.status='active'
            AND k.not_before::timestamptz <= clock_timestamp()
            AND k.expires_at::timestamptz > clock_timestamp()
        $body$""")
    connection.execute("REVOKE ALL ON FUNCTION sentinel_bound_collector_metadata() FROM PUBLIC")
    connection.execute("GRANT EXECUTE ON FUNCTION sentinel_bound_collector_metadata() TO sentinel_app")
