"""Operational ingestion usage for the unbilled development workflow."""

import sqlite3

from backend.configuration.features import Feature, enabled_for
from backend.database.connection import get_database_backend
from backend.events.contracts import utc_text
from backend.events.errors import EventServiceError


def inspect_usage(*, tenant_id, principal, since, until, source_id):
    if principal.tenant_id != tenant_id or "tenant:manage" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    try:
        with get_database_backend().transaction() as connection:
            if not enabled_for(tenant_id=tenant_id, feature=Feature.OPERATIONAL_USAGE, connection=connection):
                raise EventServiceError(404, "Operational usage unavailable")
            row = connection.execute(
                """SELECT COUNT(*) AS accepted_events, COALESCE(SUM(accepted_bytes),0) AS accepted_bytes,
                          COALESCE(SUM(processing_us),0) AS ingestion_processing_us
                   FROM accepted_ingestion_usage WHERE tenant_id=? AND accepted_at>=? AND accepted_at<?
                   AND (CAST(? AS TEXT) IS NULL OR source_id=?)""",
                (tenant_id, utc_text(since), utc_text(until), source_id, source_id),
            ).fetchone()
            retained = connection.execute(
                """SELECT COUNT(*) AS retained_payloads, COALESCE(SUM(length(body)),0) AS retained_payload_bytes
                   FROM raw_event_payloads WHERE tenant_id=?""",
                (tenant_id,),
            ).fetchone()
            seconds = (until - since).total_seconds()
            return {**dict(row), **dict(retained), "since": utc_text(since), "until": utc_text(until),
                    "source_id": source_id, "accepted_events_per_second": row["accepted_events"] / seconds,
                    "accepted_bytes_per_second": row["accepted_bytes"] / seconds}
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Operational usage unavailable") from exc
