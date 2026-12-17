"""Tenant operator diagnostics for durable event and correlation handoffs."""

import sqlite3
from contextlib import closing, nullcontext

from backend.database.connection import get_connection, transaction
from backend.database.retention_schema import MANAGE_GRANT
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError

_HEALTH_QUERY = f"""WITH active_grant AS ({MANAGE_GRANT.format(tenant="?", actor="?")}),
                   snapshot AS (SELECT CAST(? AS TEXT) AS observed_at),
                   queues(queue) AS (VALUES ('event_outbox'), ('correlation_outbox')),
                   live AS (
                       SELECT 'event_outbox' AS queue,status,created_at,available_at,lease_expires_at
                       FROM event_outbox WHERE tenant_id=? AND status<>'completed'
                       UNION ALL
                       SELECT 'correlation_outbox',status,created_at,available_at,lease_expires_at
                       FROM correlation_outbox WHERE tenant_id=? AND status<>'completed'
                   )
                   SELECT queues.queue,
                          COUNT(CASE WHEN status='pending' AND available_at<=observed_at THEN 1 END) AS ready,
                          COUNT(CASE WHEN status='pending' AND available_at>observed_at THEN 1 END) AS scheduled,
                          COUNT(CASE WHEN status='leased' AND lease_expires_at>observed_at THEN 1 END) AS leased,
                          COUNT(CASE WHEN status='leased' AND lease_expires_at<=observed_at
                                     THEN 1 END) AS expired_leases,
                          COUNT(CASE WHEN status='dead_letter' THEN 1 END) AS dead_letter,
                          MIN(CASE WHEN (status='pending' AND available_at<=observed_at)
                                       OR (status='leased' AND lease_expires_at<=observed_at)
                                   THEN created_at END) AS oldest_claimable_created_at
                   FROM queues CROSS JOIN snapshot LEFT JOIN live ON queues.queue=live.queue
                   WHERE EXISTS (SELECT 1 FROM active_grant)
                   GROUP BY queues.queue"""


def inspect_outbox_health(*, tenant_id, principal, connection=None):
    if principal.tenant_id != tenant_id or "tenant:manage" not in principal.permissions:
        raise EventServiceError(403, "Outbox diagnostics require tenant management permission")

    observed_at = utc_text(utc_now())
    try:
        with (closing(get_connection()) if connection is None else nullcontext(connection)) as conn:
            # PostgreSQL binds the signed tenant assertion for the transaction.
            # SQLite takes a read snapshot for the single query without a writer lock.
            scope = transaction(conn) if getattr(conn, "dialect", None) == "postgresql" else nullcontext(conn)
            with scope:
                rows = conn.execute(
                    _HEALTH_QUERY, (tenant_id, principal.user_id, observed_at, tenant_id, tenant_id),
                ).fetchall()
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Outbox diagnostics unavailable") from exc

    if not rows:
        raise EventServiceError(403, "Outbox diagnostics require tenant management permission")
    result = {"observed_at": observed_at}
    for row in rows:
        snapshot = dict(row)
        queue = snapshot.pop("queue")
        result[queue] = snapshot
    return result
