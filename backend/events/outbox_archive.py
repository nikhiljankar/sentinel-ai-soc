"""Tenant-authorized archival of completed delivery payloads."""
import hashlib
import sqlite3
from datetime import UTC, datetime

from backend.database.connection import get_connection, transaction
from backend.database.outbox_schema import HOLD_QUERY, QUEUES
from backend.events.audit import append_event_audit
from backend.events.retention import RetentionAuthorizationError, _authorize


def payload_digest(event_json):
    return hashlib.sha256(event_json.encode("utf-8")).hexdigest()


def archived_identity(connection, queue, tenant_id, event_id, schema_version, event_json):
    row = connection.execute(
        f"""SELECT outbox_id,schema_version,payload_sha256 FROM {queue}_identities
            WHERE tenant_id=? AND event_id=? AND archived_at IS NOT NULL""",
        (tenant_id, event_id),
    ).fetchone()
    if row is None:
        return None
    if row[1] != schema_version or row[2] != payload_digest(event_json):
        raise sqlite3.IntegrityError("event outbox identity conflicts with archived handoff")
    return row[0]


def _sqlite_archive(conn, queue, tenant, actor, cutoff, now, limit):
    held = HOLD_QUERY.format(tenant="o.tenant_id", event="o.event_id")
    rows = conn.execute(
        f"""SELECT o.outbox_id,o.event_id,o.completed_at,o.canonical_event_json FROM {queue} o
            WHERE o.tenant_id=? AND o.status='completed' AND o.completed_at<=?
              AND NOT EXISTS ({held})
            ORDER BY o.completed_at,o.outbox_id LIMIT ?""",
        (tenant, cutoff, limit),
    ).fetchall()
    for outbox_id, event_id, completed, event_json in rows:
        scope = (queue, tenant, outbox_id)
        conn.create_function("sentinel_outbox_archive_allowed", 3, lambda *args: int(args == scope))
        try:
            ingestion_update = ""
            ingestion_values = ()
            if queue == "event_outbox":
                source, instance, key, content, ingestion, evidence = conn.execute(
                    """SELECT source_id,source_instance_id,idempotency_key,content_sha256,
                              ingestion_id,raw_payload_ref FROM security_events WHERE tenant_id=? AND event_id=?""",
                    (tenant, event_id),
                ).fetchone()
                ingestion_update = """,source_id=?,source_instance_id=?,idempotency_sha256=?,
                    content_sha256=?,ingestion_id=?,raw_payload_ref=?"""
                ingestion_values = (source, instance, payload_digest(key), content, ingestion, evidence)
            changed = conn.execute(
                f"""UPDATE {queue}_identities
                    SET completed_at=?,archived_at=?,payload_sha256=? {ingestion_update}
                    WHERE tenant_id=? AND outbox_id=? AND archived_at IS NULL""",
                (completed, now, payload_digest(event_json), *ingestion_values, tenant, outbox_id),
            ).rowcount
            if changed != 1:
                raise sqlite3.IntegrityError("completed outbox identity is missing")
            conn.execute(f"DELETE FROM {queue} WHERE tenant_id=? AND outbox_id=?", (tenant, outbox_id))
        finally:
            conn.create_function("sentinel_outbox_archive_allowed", 3, lambda *_: 0)
        append_event_audit(conn, tenant_id=tenant, actor_type="user", actor_id=actor,
                           action="outbox.completed.archived", resource_type=queue,
                           resource_id=outbox_id, reason=event_id)
    return len(rows)


def archive_completed(*, tenant_id, principal, completed_before, limit=100, connection=None):
    """Archive at most limit completed entries per queue using an explicit cutoff."""
    now = datetime.now(UTC)
    if not isinstance(completed_before, datetime) or completed_before.utcoffset() is None:
        raise ValueError("archive cutoff must have a UTC offset")
    if completed_before > now or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("invalid archive cutoff or batch limit")
    cutoff = completed_before.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    owns = connection is None
    conn = connection or get_connection()
    try:
        with transaction(conn):
            _authorize(conn, tenant_id, principal)
            result = {}
            for queue in QUEUES:
                if getattr(conn, "dialect", None) == "postgresql":
                    result[queue] = conn.execute(
                        f"SELECT archive_{queue}(?,?,?)", (tenant_id, cutoff, limit),
                    ).fetchone()[0]
                else:
                    result[queue] = _sqlite_archive(
                        conn, queue, tenant_id, principal.user_id, cutoff,
                        now.isoformat(timespec="microseconds").replace("+00:00", "Z"), limit,
                    )
            return result
    except sqlite3.DatabaseError as exc:
        if getattr(exc.__cause__, "sqlstate", None) == "42501":
            raise RetentionAuthorizationError("outbox archival authorization required") from exc
        raise
    finally:
        if owns:
            conn.close()
