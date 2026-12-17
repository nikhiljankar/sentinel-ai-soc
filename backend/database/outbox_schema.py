"""v21 completed handoff identities and guarded archival."""
from backend.database.retention_schema import MANAGE_GRANT, quote_literal

QUEUES = ("event_outbox", "correlation_outbox")
HOLD_QUERY = """SELECT 1 FROM security_events e
    JOIN raw_event_payloads r ON r.tenant_id=e.tenant_id AND r.evidence_id=e.raw_payload_ref
    LEFT JOIN evidence_legal_holds h ON h.tenant_id=r.tenant_id AND h.evidence_id=r.evidence_id
    WHERE e.tenant_id={tenant} AND e.event_id={event} AND COALESCE(h.held=1,r.legal_hold='1')"""


def install_outbox_archive(connection, quote):
    postgres = getattr(connection, "dialect", None) == "postgresql"
    if postgres:
        schema_name, owner_name = connection.execute("SELECT current_schema(),current_user").fetchone()
        schema, owner = quote(schema_name), quote(owner_name)
    for queue in QUEUES:
        identity = f"{queue}_identities"
        ingestion_columns = """
            source_id TEXT, source_instance_id TEXT, idempotency_sha256 TEXT,
            content_sha256 TEXT, ingestion_id TEXT, raw_payload_ref TEXT,
        """ if queue == "event_outbox" else ""
        connection.execute(f"""CREATE TABLE {identity} (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            outbox_id TEXT NOT NULL, event_id TEXT NOT NULL, schema_version TEXT NOT NULL,
            completed_at TEXT, archived_at TEXT, payload_sha256 TEXT,
            {ingestion_columns}
            PRIMARY KEY(tenant_id,outbox_id), UNIQUE(tenant_id,event_id),
            CHECK ((archived_at IS NULL AND completed_at IS NULL AND payload_sha256 IS NULL)
                OR (archived_at IS NOT NULL AND completed_at IS NOT NULL
                    AND payload_sha256 IS NOT NULL AND length(payload_sha256)=64))
        )""")
        if postgres:
            # The owner can see legacy rows only within this transactional backfill.
            connection.execute(f"CREATE POLICY outbox_identity_backfill ON {queue} FOR SELECT TO {owner} USING (true)")
        connection.execute(f"""INSERT INTO {identity}(tenant_id,outbox_id,event_id,schema_version)
            SELECT tenant_id,outbox_id,event_id,schema_version FROM {queue}""")
        if postgres:
            connection.execute(f"DROP POLICY outbox_identity_backfill ON {queue}")
            _postgres_queue(connection, queue, identity, schema, quote_literal(owner_name), quote)
        else:
            _sqlite_queue(connection, queue, identity)
        connection.execute(f"""CREATE INDEX idx_{queue}_archive_ready
            ON {queue}(tenant_id,completed_at,outbox_id) WHERE status='completed'""")
    connection.execute("""CREATE UNIQUE INDEX idx_archived_ingestion_key
        ON event_outbox_identities(tenant_id,source_id,source_instance_id,idempotency_sha256)
        WHERE archived_at IS NOT NULL""")


def _sqlite_queue(connection, queue, identity):
    history = f"{queue}_history"
    objects = connection.execute("""SELECT type,name,sql FROM sqlite_master
        WHERE tbl_name=? AND sql IS NOT NULL ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END,name""",
        (history,),
    ).fetchall()
    connection.execute(f"ALTER TABLE {history} RENAME TO {history}_v20")
    definition = objects[0][2].replace(f"REFERENCES {queue}(", f"REFERENCES {identity}(")
    connection.execute(definition)
    connection.execute(f"INSERT INTO {history} SELECT * FROM {history}_v20")
    connection.execute(f"DROP TABLE {history}_v20")
    for _, _, sql in objects[1:]:
        connection.execute(sql)
    connection.execute(f"""CREATE TRIGGER {history}_sealed BEFORE INSERT ON {history}
        WHEN EXISTS (SELECT 1 FROM {history} h WHERE h.tenant_id=NEW.tenant_id
                     AND h.transition_id=NEW.transition_id)
          OR EXISTS (SELECT 1 FROM {identity} i WHERE i.tenant_id=NEW.tenant_id
                     AND i.outbox_id=NEW.outbox_id AND i.archived_at IS NOT NULL)
        BEGIN SELECT RAISE(ABORT,'outbox history is append only'); END""")
    connection.execute(f"""CREATE TRIGGER {queue}_registered_duplicate BEFORE INSERT ON {queue}
        WHEN EXISTS (SELECT 1 FROM {identity} i WHERE i.tenant_id=NEW.tenant_id
                     AND (i.event_id=NEW.event_id OR i.outbox_id=NEW.outbox_id))
        BEGIN SELECT RAISE(IGNORE); END""")
    connection.execute(f"""CREATE TRIGGER {queue}_register_identity AFTER INSERT ON {queue}
        BEGIN INSERT INTO {identity}(tenant_id,outbox_id,event_id,schema_version)
              VALUES(NEW.tenant_id,NEW.outbox_id,NEW.event_id,NEW.schema_version); END""")
    connection.execute(f"""CREATE TRIGGER {identity}_validate_insert BEFORE INSERT ON {identity}
        WHEN NEW.archived_at IS NOT NULL OR EXISTS (
            SELECT 1 FROM {identity} i WHERE i.tenant_id=NEW.tenant_id
              AND (i.event_id=NEW.event_id OR i.outbox_id=NEW.outbox_id)
        ) OR NOT EXISTS (
            SELECT 1 FROM {queue} o WHERE o.tenant_id=NEW.tenant_id AND o.outbox_id=NEW.outbox_id
              AND o.event_id=NEW.event_id AND o.schema_version=NEW.schema_version)
        BEGIN SELECT RAISE(ABORT,'outbox identity requires an active handoff'); END""")
    connection.execute(f"""CREATE TRIGGER {identity}_no_update BEFORE UPDATE ON {identity}
        WHEN OLD.archived_at IS NOT NULL OR NEW.archived_at IS NULL
          OR NEW.tenant_id<>OLD.tenant_id OR NEW.outbox_id<>OLD.outbox_id
          OR NEW.event_id<>OLD.event_id OR NEW.schema_version<>OLD.schema_version
          OR sentinel_outbox_archive_allowed('{queue}',OLD.tenant_id,OLD.outbox_id) IS NOT 1
        BEGIN SELECT RAISE(ABORT,'outbox identity is immutable'); END""")
    connection.execute(f"""CREATE TRIGGER {identity}_no_delete BEFORE DELETE ON {identity}
        BEGIN SELECT RAISE(ABORT,'outbox identity is immutable'); END""")
    connection.execute(f"DROP TRIGGER IF EXISTS {queue}_no_delete")
    # The guarded identity update and this delete share a single write transaction.
    # A committed active row can therefore never carry an archived receipt.
    connection.execute(f"""CREATE TRIGGER {queue}_no_delete BEFORE DELETE ON {queue}
        WHEN OLD.status<>'completed'
          OR NOT EXISTS (SELECT 1 FROM {identity} i WHERE i.tenant_id=OLD.tenant_id
                         AND i.outbox_id=OLD.outbox_id AND i.archived_at IS NOT NULL)
        BEGIN SELECT RAISE(ABORT,'outbox deletion requires completed archival'); END""")


def _postgres_queue(connection, queue, identity, schema, owner_literal, quote):
    history = f"{queue}_history"
    constraint = connection.execute("""SELECT conname FROM pg_constraint
        WHERE conrelid=to_regclass(?) AND confrelid=to_regclass(?) AND contype='f'""",
        (history, queue),
    ).fetchone()[0]
    connection.execute(f"ALTER TABLE {history} DROP CONSTRAINT {quote(constraint)}")
    connection.execute(f"""ALTER TABLE {history} ADD CONSTRAINT {history}_identity_fk
        FOREIGN KEY(tenant_id,outbox_id) REFERENCES {identity}(tenant_id,outbox_id)""")
    connection.execute(f"ALTER TABLE {identity} ENABLE ROW LEVEL SECURITY")
    connection.execute(f"ALTER TABLE {identity} FORCE ROW LEVEL SECURITY")
    connection.execute(f"""CREATE POLICY tenant_isolation ON {identity}
        USING (tenant_id=sentinel_current_tenant_context())
        WITH CHECK (tenant_id=sentinel_current_tenant_context())""")
    connection.execute(f"REVOKE ALL ON {identity} FROM PUBLIC,sentinel_app")
    connection.execute(f"GRANT SELECT ON {identity} TO sentinel_app")
    connection.execute(f"REVOKE DELETE ON {queue} FROM PUBLIC,sentinel_app")

    path = f"SET search_path=pg_catalog,{schema},pg_temp"
    connection.execute(f"""CREATE FUNCTION seal_{history}() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER {path} AS $body$
        DECLARE archived text;
        BEGIN
          SELECT i.archived_at INTO archived FROM {identity} i
          WHERE i.tenant_id=NEW.tenant_id AND i.outbox_id=NEW.outbox_id FOR SHARE;
          IF archived IS NOT NULL THEN
            RAISE EXCEPTION 'archived outbox history is sealed' USING ERRCODE='42501';
          END IF;
          RETURN NEW;
        END;
        $body$""")
    connection.execute(f"REVOKE ALL ON FUNCTION seal_{history}() FROM PUBLIC")
    connection.execute(f"""CREATE TRIGGER {history}_sealed BEFORE INSERT ON {history}
        FOR EACH ROW EXECUTE FUNCTION seal_{history}()""")
    connection.execute(f"""CREATE FUNCTION register_{queue}_identity() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER {path} AS $body$
        BEGIN
          INSERT INTO {identity}(tenant_id,outbox_id,event_id,schema_version)
          VALUES(NEW.tenant_id,NEW.outbox_id,NEW.event_id,NEW.schema_version)
          ON CONFLICT(tenant_id,event_id) DO NOTHING;
          IF NOT FOUND THEN RETURN NULL; END IF;
          RETURN NEW;
        END;
        $body$""")
    connection.execute(f"REVOKE ALL ON FUNCTION register_{queue}_identity() FROM PUBLIC")
    connection.execute(f"""CREATE TRIGGER {queue}_register_identity BEFORE INSERT ON {queue}
        FOR EACH ROW EXECUTE FUNCTION register_{queue}_identity()""")
    connection.execute(f"""CREATE FUNCTION guard_{queue}_delete() RETURNS trigger
        LANGUAGE plpgsql {path} AS $body$
        BEGIN
          IF current_user <> {owner_literal} OR OLD.status<>'completed' OR NOT EXISTS (
            SELECT 1 FROM {identity} i WHERE i.tenant_id=OLD.tenant_id
                     AND i.outbox_id=OLD.outbox_id AND i.archived_at IS NOT NULL
          ) THEN RAISE EXCEPTION 'outbox deletion requires completed archival' USING ERRCODE='42501';
          END IF;
          RETURN OLD;
        END;
        $body$""")
    connection.execute(f"DROP TRIGGER IF EXISTS {queue}_no_delete ON {queue}")
    connection.execute(f"""CREATE TRIGGER {queue}_no_delete BEFORE DELETE ON {queue}
        FOR EACH ROW EXECUTE FUNCTION guard_{queue}_delete()""")
    connection.execute(f"""CREATE FUNCTION guard_{identity}() RETURNS trigger
        LANGUAGE plpgsql {path} AS $body$
        BEGIN
          IF TG_OP='DELETE' THEN
            RAISE EXCEPTION 'outbox identity is immutable' USING ERRCODE='42501';
          END IF;
          IF OLD.archived_at IS NOT NULL OR NEW.archived_at IS NULL
             OR ROW(OLD.tenant_id,OLD.outbox_id,OLD.event_id,OLD.schema_version)
                IS DISTINCT FROM ROW(NEW.tenant_id,NEW.outbox_id,NEW.event_id,NEW.schema_version) THEN
            RAISE EXCEPTION 'outbox identity is immutable' USING ERRCODE='42501';
          END IF;
          RETURN NEW;
        END;
        $body$""")
    connection.execute(f"""CREATE TRIGGER {identity}_immutable BEFORE UPDATE OR DELETE ON {identity}
        FOR EACH ROW EXECUTE FUNCTION guard_{identity}()""")

    grant = MANAGE_GRANT.format(tenant="p_tenant", actor="actor")
    held = HOLD_QUERY.format(tenant="p_tenant", event="item.event_id")
    function = f"archive_{queue}"
    ingestion_update = """,
        (source_id,source_instance_id,idempotency_sha256,content_sha256,ingestion_id,raw_payload_ref)=(
          SELECT e.source_id,e.source_instance_id,encode(sha256(convert_to(e.idempotency_key,'UTF8')),'hex'),
                 e.content_sha256,e.ingestion_id,e.raw_payload_ref
          FROM security_events e WHERE e.tenant_id=p_tenant AND e.event_id=item.event_id
        )""" if queue == "event_outbox" else ""
    connection.execute(f"""CREATE FUNCTION {function}(p_tenant text,p_cutoff text,p_limit integer)
        RETURNS integer LANGUAGE plpgsql SECURITY DEFINER {path} AS $body$
        DECLARE actor text; item record; archived integer := 0;
        BEGIN
          SELECT s.principal_id INTO actor FROM tenant_context_sessions s
            WHERE s.backend_pid=pg_backend_pid() AND s.tenant_id=p_tenant
              AND s.expires_at>clock_timestamp();
          IF actor IS NULL OR NOT EXISTS ({grant}) THEN
            RAISE EXCEPTION 'outbox archival authorization required' USING ERRCODE='42501';
          END IF;
          IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_cutoff IS NULL
            OR p_cutoff::timestamptz > clock_timestamp()
            OR current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'invalid outbox archival bounds' USING ERRCODE='22023';
          END IF;
          FOR item IN SELECT o.* FROM {queue} o
            WHERE o.tenant_id=p_tenant AND o.status='completed'
              AND o.completed_at::timestamptz<=p_cutoff::timestamptz
              AND NOT EXISTS ({HOLD_QUERY.format(tenant='o.tenant_id', event='o.event_id')})
            ORDER BY o.completed_at,o.outbox_id LIMIT p_limit FOR UPDATE SKIP LOCKED
          LOOP
            PERFORM 1 FROM raw_event_payloads r JOIN security_events e
              ON e.tenant_id=r.tenant_id AND e.raw_payload_ref=r.evidence_id
              WHERE r.tenant_id=p_tenant AND e.event_id=item.event_id FOR UPDATE OF r;
            IF EXISTS ({held}) THEN CONTINUE; END IF;
            UPDATE {identity} SET completed_at=item.completed_at,
                archived_at=clock_timestamp()::text,
                payload_sha256=encode(sha256(convert_to(item.canonical_event_json,'UTF8')),'hex')
                {ingestion_update}
              WHERE tenant_id=p_tenant AND outbox_id=item.outbox_id;
            IF NOT FOUND THEN RAISE EXCEPTION 'completed outbox identity is missing'; END IF;
            DELETE FROM {queue} WHERE tenant_id=p_tenant AND outbox_id=item.outbox_id;
            INSERT INTO audit_events(tenant_id,id,actor_type,actor_id,action,resource_type,resource_id,
                                     outcome,reason)
              VALUES(p_tenant,'aud_' || replace(gen_random_uuid()::text,'-',''),'user',actor,
                     'outbox.completed.archived','{queue}',item.outbox_id,'success',item.event_id);
            archived := archived + 1;
          END LOOP;
          RETURN archived;
        END;
        $body$""")
    connection.execute(f"REVOKE ALL ON FUNCTION {function}(text,text,integer) FROM PUBLIC")
    connection.execute(f"GRANT EXECUTE ON FUNCTION {function}(text,text,integer) TO sentinel_app")
