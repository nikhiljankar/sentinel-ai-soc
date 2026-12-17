"""Tenant-scoped investigation cases and their analyst lifecycle."""

import sqlite3
import uuid

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError


CASE_TRANSITIONS = {
    "draft": {"open", "cancelled"},
    "open": {"closed", "cancelled"},
    "closed": {"open"},
    "cancelled": set(),
}

_CASE_QUERY = """SELECT c.tenant_id,c.case_id,c.title,c.created_by,c.created_at,
                        COALESCE(s.status,'draft') AS status,
                        COALESCE(s.revision,1) AS revision,
                        COALESCE(s.updated_at,c.created_at) AS updated_at
                 FROM investigation_cases c LEFT JOIN investigation_case_state s
                   ON s.tenant_id=c.tenant_id AND s.case_id=c.case_id
                 WHERE c.tenant_id=?"""


def create_draft(*, principal, title, request_id, source_ip):
    if "cases:create" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    case_id = "cas_" + uuid.uuid4().hex
    created_at = utc_text(utc_now())
    try:
        with get_database_backend().transaction() as connection:
            connection.execute(
                """INSERT INTO investigation_cases(tenant_id,case_id,title,created_by,created_at)
                   VALUES(?,?,?,?,?)""",
                (principal.tenant_id, case_id, title, principal.user_id, created_at),
            )
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="case.draft.created",
                resource_type="investigation_case", resource_id=case_id,
                request_id=request_id, source_ip=source_ip,
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Case creation unavailable") from exc
    return {
        "tenant_id": principal.tenant_id, "case_id": case_id, "title": title,
        "created_by": principal.user_id, "created_at": created_at,
        "case_type": "investigation", "status": "draft", "revision": 1, "updated_at": created_at,
    }


def get_draft(*, principal, case_id, request_id, source_ip):
    if "cases:read" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    try:
        with get_database_backend().transaction() as connection:
            row = connection.execute(
                _CASE_QUERY + " AND c.case_id=?",
                (principal.tenant_id, case_id),
            ).fetchone()
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="case.draft.read" if row is None or row["status"] == "draft" else "case.read",
                resource_type="investigation_case", resource_id=case_id,
                outcome="success" if row else "denied",
                request_id=request_id, source_ip=source_ip,
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Case query unavailable") from exc
    if row is None:
        raise EventServiceError(404, "Case not found")
    return {**dict(row), "case_type": "investigation"}


def list_cases(*, principal, limit, offset, request_id, source_ip):
    if "cases:read" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            rows = connection.execute(
                _CASE_QUERY + " ORDER BY c.case_id LIMIT ? OFFSET ?",
                (tenant_id, limit, offset),
            ).fetchall()
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="case.list.read", resource_type="investigation_case",
                request_id=request_id, source_ip=source_ip,
            )
            return [{**dict(row), "case_type": "investigation"} for row in rows]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Case query unavailable") from exc


def transition_case(*, principal, case_id, status, revision, reason, request_id, source_ip):
    if not {"cases:read", "cases:transition"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            row = connection.execute(_CASE_QUERY + " AND c.case_id=?", (tenant_id, case_id)).fetchone()
            if row is None:
                raise EventServiceError(404, "Case not found")
            if row["revision"] != revision:
                raise EventServiceError(409, "Case revision has changed")
            previous_status = row["status"]
            if status not in CASE_TRANSITIONS[previous_status]:
                raise EventServiceError(409, "Invalid investigation transition")

            updated_at = utc_text(utc_now())
            result = connection.execute(
                """INSERT INTO investigation_case_state(tenant_id,case_id,status,revision,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(tenant_id,case_id) DO UPDATE SET
                     status=excluded.status,revision=excluded.revision,updated_at=excluded.updated_at
                   WHERE investigation_case_state.revision=?""",
                (tenant_id, case_id, status, revision + 1, updated_at, revision),
            )
            if result.rowcount != 1:
                raise EventServiceError(409, "Case revision has changed")
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="case.transitioned", resource_type="investigation_case", resource_id=case_id,
                request_id=request_id, source_ip=source_ip,
                reason=f"{previous_status} -> {status} (revision {revision + 1}): {reason}",
            )
            return {**dict(row), "case_type": "investigation", "status": status,
                    "revision": revision + 1, "updated_at": updated_at}
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Case transition unavailable") from exc


def link_alert(*, principal, case_id, alert_id, reason, request_id, source_ip):
    if not {"cases:link", "cases:read", "alerts:read"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            pair = connection.execute(
                """SELECT 1 FROM investigation_cases c JOIN detection_alerts a ON a.tenant_id=c.tenant_id
                   WHERE c.tenant_id=? AND c.case_id=? AND a.alert_id=?""",
                (tenant_id, case_id, alert_id),
            ).fetchone()
            if pair is not None:
                result = connection.execute(
                    """INSERT INTO investigation_case_alerts(tenant_id,case_id,alert_id,linked_by,linked_at)
                       VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,case_id,alert_id) DO NOTHING""",
                    (tenant_id, case_id, alert_id, principal.user_id, utc_text(utc_now())),
                )
                if result.rowcount == 1:
                    append_event_audit(
                        connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                        action="case.alert.linked", resource_type="investigation_case", resource_id=case_id,
                        request_id=request_id, source_ip=source_ip, reason=f"alert_id={alert_id}; {reason}",
                    )
                return dict(connection.execute(
                    """SELECT alert_id,linked_by,linked_at FROM investigation_case_alerts
                       WHERE tenant_id=? AND case_id=? AND alert_id=?""",
                    (tenant_id, case_id, alert_id),
                ).fetchone())
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="case.alert.link.denied", resource_type="investigation_case",
                resource_id=case_id, outcome="denied", request_id=request_id, source_ip=source_ip,
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Case linking unavailable") from exc
    raise EventServiceError(404, "Case or alert not found")


def list_alert_links(*, principal, case_id, limit, offset, request_id, source_ip):
    if not {"cases:read", "alerts:read"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            case = connection.execute(
                "SELECT 1 FROM investigation_cases WHERE tenant_id=? AND case_id=?",
                (tenant_id, case_id),
            ).fetchone()
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="case.alert.links.read", resource_type="investigation_case", resource_id=case_id,
                outcome="success" if case else "denied", request_id=request_id, source_ip=source_ip,
            )
            if case is not None:
                links = connection.execute(
                    """SELECT alert_id,linked_by,linked_at FROM investigation_case_alerts
                       WHERE tenant_id=? AND case_id=? ORDER BY alert_id LIMIT ? OFFSET ?""",
                    (tenant_id, case_id, limit, offset),
                )
                return [dict(link) for link in links]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Case query unavailable") from exc
    raise EventServiceError(404, "Case not found")
