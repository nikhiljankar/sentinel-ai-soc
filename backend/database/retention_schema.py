"""Database controls for the v20 retention workflow."""

# Keep this predicate shared by the SQLite service and PostgreSQL procedure.
# Soft references in correlation are protected in addition to enforced FKs.
REFERENCED_EVENT = """
    EXISTS (SELECT 1 FROM detection_alerts d WHERE d.tenant_id=e.tenant_id AND d.event_id=e.event_id)
    OR EXISTS (SELECT 1 FROM event_outbox o WHERE o.tenant_id=e.tenant_id AND o.event_id=e.event_id)
    OR EXISTS (SELECT 1 FROM correlation_outbox o WHERE o.tenant_id=e.tenant_id AND o.event_id=e.event_id)
    OR EXISTS (SELECT 1 FROM correlation_group_members m WHERE m.tenant_id=e.tenant_id AND m.event_id=e.event_id)
"""

MANAGE_GRANT = """
    SELECT 1 FROM tenant_memberships m
    JOIN users u ON u.id=m.user_id AND u.status='active'
    JOIN tenants t ON t.id=m.tenant_id AND t.status='active'
    JOIN membership_role_grants g ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id
      AND g.revoked_at IS NULL
    JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
    JOIN role_permissions rp ON rp.role_id=r.id AND rp.permission_code='tenant:manage'
    WHERE m.status='active' AND m.tenant_id={tenant} AND m.user_id={actor}
"""


def finding_references(*, postgresql, tenant, evidence, historical=None):
    if postgresql:
        items = "jsonb_array_elements(f.evidence_refs_json::jsonb) AS refs(ref)"
        kind, identifier = "ref->>'kind'", "ref->>'id'"
    else:
        items = "json_each(f.evidence_refs_json)"
        kind, identifier = "json_extract(value,'$.kind')", "json_extract(value,'$.id')"
    state = ""
    if historical is True:
        state = "AND f.status IN ('resolved','withdrawn')"
    elif historical is False:
        state = "AND f.status NOT IN ('resolved','withdrawn')"
    return f"""EXISTS (
        SELECT 1 FROM findings f CROSS JOIN {items}
        WHERE f.tenant_id={tenant} {state} AND (
          ({kind}='evidence' AND {identifier}={evidence})
          OR ({kind}='event' AND EXISTS (
            SELECT 1 FROM security_events e
            WHERE e.tenant_id=f.tenant_id AND e.raw_payload_ref={evidence}
              AND e.event_id={identifier}
          ))
        )
    )"""


def install_retention_schema(connection, quote_identifier):
    connection.execute("""CREATE TABLE evidence_legal_holds (
        tenant_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
        held INTEGER NOT NULL CHECK(held IN (0,1)),
        PRIMARY KEY(tenant_id,evidence_id),
        FOREIGN KEY(tenant_id,evidence_id) REFERENCES raw_event_payloads(tenant_id,evidence_id)
    )""")
    connection.execute("""CREATE INDEX idx_security_events_evidence
        ON security_events(tenant_id,raw_payload_ref)""")
    if getattr(connection, "dialect", None) == "postgresql":
        _install_postgresql(connection, quote_identifier)
    else:
        _install_sqlite(connection)


def _install_sqlite(connection):
    for table, column in (("security_events", "raw_payload_ref"),
                          ("raw_event_payloads", "evidence_id")):
        connection.execute(f"DROP TRIGGER {table}_no_delete")
        connection.execute(f"""CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table}
            WHEN sentinel_retention_allowed('expire',OLD.tenant_id,OLD.{column}) IS NOT 1
            BEGIN SELECT RAISE(ABORT,'evidence and events are append only'); END""")
    for action, operation, row in (
        ("hold", "INSERT", "NEW"), ("hold", "UPDATE", "NEW"), ("expire", "DELETE", "OLD"),
    ):
        connection.execute(f"""CREATE TRIGGER evidence_legal_holds_{operation.lower()}
            BEFORE {operation} ON evidence_legal_holds
            WHEN sentinel_retention_allowed('{action}',{row}.tenant_id,{row}.evidence_id) IS NOT 1
            BEGIN SELECT RAISE(ABORT,'legal hold changes require retention authorization'); END""")


def _install_postgresql(connection, quote_identifier):
    schema, owner = connection.execute("SELECT current_schema(),current_user").fetchone()
    schema = quote_identifier(schema)
    connection.execute("ALTER TABLE evidence_legal_holds ENABLE ROW LEVEL SECURITY")
    connection.execute("ALTER TABLE evidence_legal_holds FORCE ROW LEVEL SECURITY")
    connection.execute("""CREATE POLICY tenant_isolation ON evidence_legal_holds
        USING (tenant_id=sentinel_current_tenant_context())
        WITH CHECK (tenant_id=sentinel_current_tenant_context())""")
    connection.execute("REVOKE ALL ON evidence_legal_holds FROM PUBLIC,sentinel_app")
    connection.execute("GRANT SELECT ON evidence_legal_holds TO sentinel_app")

    # DELETE is available to the migration owner via the procedure, never to sentinel_app.
    connection.execute("REVOKE DELETE ON raw_event_payloads,security_events FROM PUBLIC,sentinel_app")
    connection.execute(f"""CREATE FUNCTION sentinel_guard_retention_delete() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog AS $sentinel$
        BEGIN
          IF current_user <> {quote_literal(owner)} THEN
            RAISE EXCEPTION 'evidence and events are append only' USING ERRCODE='42501';
          END IF;
          RETURN OLD;
        END;
        $sentinel$""")
    for table in ("raw_event_payloads", "security_events"):
        connection.execute(f"DROP TRIGGER {table}_no_delete ON {table}")
        connection.execute(f"""CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION sentinel_guard_retention_delete()""")

    grant_query = MANAGE_GRANT.format(tenant="p_tenant", actor="actor")
    linked_finding = finding_references(postgresql=True, tenant="p_tenant", evidence="p_evidence")
    connection.execute(f"""CREATE FUNCTION sentinel_retention_action(
          p_tenant text,p_evidence text,p_action text,p_request text,p_source_ip text)
        RETURNS integer LANGUAGE plpgsql SECURITY DEFINER
        SET search_path=pg_catalog,{schema},pg_temp AS $sentinel$
        DECLARE
          actor text;
          is_held boolean;
          collected text;
          cutoff timestamptz;
          deleted integer := 0;
        BEGIN
          SELECT s.principal_id INTO actor FROM tenant_context_sessions s
            WHERE s.backend_pid=pg_backend_pid() AND s.tenant_id=p_tenant
              AND s.expires_at>clock_timestamp();
          IF actor IS NULL OR NOT EXISTS ({grant_query}) THEN
            RAISE EXCEPTION 'retention authorization required' USING ERRCODE='42501';
          END IF;
          IF p_action IS NULL OR p_action NOT IN ('set','released','expired') THEN
            RAISE EXCEPTION 'invalid retention action' USING ERRCODE='22023';
          END IF;
          IF current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'retention requires read committed isolation' USING ERRCODE='25001';
          END IF;

          SELECT r.collected_at, statement_timestamp() -
              make_interval(days => COALESCE(p.ttl_days, 90))
            INTO collected, cutoff
          FROM raw_event_payloads r LEFT JOIN retention_policies p
            ON p.tenant_id=r.tenant_id AND p.retention_class=r.retention_class
          WHERE r.tenant_id=p_tenant AND r.evidence_id=p_evidence
          FOR UPDATE OF r;
          IF NOT FOUND THEN RETURN -1; END IF;

          IF p_action='expired' THEN
            SELECT COALESCE(h.held=1,r.legal_hold='1') INTO is_held
            FROM raw_event_payloads r LEFT JOIN evidence_legal_holds h
              ON h.tenant_id=r.tenant_id AND h.evidence_id=r.evidence_id
            WHERE r.tenant_id=p_tenant AND r.evidence_id=p_evidence;
            IF is_held OR collected::timestamptz >= cutoff OR {linked_finding} OR EXISTS (
              SELECT 1 FROM security_events e
              LEFT JOIN retention_policies p
                ON p.tenant_id=e.tenant_id AND p.retention_class=e.retention_class
              WHERE e.tenant_id=p_tenant AND e.raw_payload_ref=p_evidence AND (
                e.ingested_at::timestamptz >= statement_timestamp() -
                  make_interval(days => COALESCE(p.ttl_days, 90))
                OR {REFERENCED_EVENT}
              )
            ) THEN RETURN -1; END IF;
            BEGIN
              DELETE FROM security_events WHERE tenant_id=p_tenant AND raw_payload_ref=p_evidence;
              GET DIAGNOSTICS deleted = ROW_COUNT;
              DELETE FROM evidence_legal_holds WHERE tenant_id=p_tenant AND evidence_id=p_evidence;
              DELETE FROM raw_event_payloads WHERE tenant_id=p_tenant AND evidence_id=p_evidence;
            EXCEPTION WHEN foreign_key_violation THEN
              RETURN -1;
            END;
          ELSE
            INSERT INTO evidence_legal_holds(tenant_id,evidence_id,held)
              VALUES(p_tenant,p_evidence,CASE WHEN p_action='set' THEN 1 ELSE 0 END)
              ON CONFLICT(tenant_id,evidence_id) DO UPDATE SET held=excluded.held;
          END IF;

          INSERT INTO audit_events(tenant_id,id,actor_type,actor_id,action,resource_type,
                                  resource_id,request_id,source_ip,outcome,reason)
          VALUES(p_tenant,'aud_' || replace(gen_random_uuid()::text,'-',''),'user',actor,
                 CASE WHEN p_action='expired' THEN 'retention.evidence.expired'
                     ELSE 'retention.legal_hold.' || p_action END,
                 'evidence',p_evidence,p_request,p_source_ip,'success',
                 json_build_object('events_deleted',deleted)::text);
          RETURN deleted;
        END;
        $sentinel$""")
    signature = "sentinel_retention_action(text,text,text,text,text)"
    connection.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    connection.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO sentinel_app")


def quote_literal(value):
    return "'" + value.replace("'", "''") + "'"
