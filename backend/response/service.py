"""Tenant-scoped recommendation and approval operations."""

import sqlite3
import uuid

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError


_RECOMMENDATION_QUERY = """SELECT r.case_id,r.recommendation_id,r.recommendation,r.recommended_by,
                                  r.recommended_at,a.approved_by,a.approved_at,a.reason
                           FROM response_recommendations r LEFT JOIN response_approvals a
                             ON a.tenant_id=r.tenant_id AND a.recommendation_id=r.recommendation_id
                           WHERE r.tenant_id=? AND r.case_id=?"""


def _recommendation_with_approval(row):
    result = dict(row)
    approval = {key: result.pop(key) for key in ("approved_by", "approved_at", "reason")}
    return {**result, "approval": approval if approval["approved_by"] is not None else None}


def recommend(*, principal, case_id, recommendation, request_id, source_ip):
    if not {"cases:read", "response:recommend"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    recommendation_id = "rec_" + uuid.uuid4().hex
    recommended_at = utc_text(utc_now())
    try:
        with get_database_backend().transaction() as connection:
            case = connection.execute(
                "SELECT 1 FROM investigation_cases WHERE tenant_id=? AND case_id=?",
                (tenant_id, case_id),
            ).fetchone()
            if case is None:
                raise EventServiceError(404, "Case not found")
            connection.execute(
                """INSERT INTO response_recommendations
                   (tenant_id,recommendation_id,case_id,recommendation,recommended_by,recommended_at)
                   VALUES(?,?,?,?,?,?)""",
                (tenant_id, recommendation_id, case_id, recommendation, principal.user_id, recommended_at),
            )
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="response.recommended", resource_type="response_recommendation",
                resource_id=recommendation_id, request_id=request_id, source_ip=source_ip,
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Response recommendation unavailable") from exc
    return {
        "case_id": case_id, "recommendation_id": recommendation_id, "recommendation": recommendation,
        "recommended_by": principal.user_id, "recommended_at": recommended_at, "approval": None,
    }


def get_recommendation(*, principal, case_id, recommendation_id, request_id, source_ip):
    if "cases:read" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            row = connection.execute(
                _RECOMMENDATION_QUERY + " AND r.recommendation_id=?",
                (tenant_id, case_id, recommendation_id),
            ).fetchone()
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="response.recommendation.read", resource_type="response_recommendation",
                resource_id=recommendation_id, request_id=request_id, source_ip=source_ip,
                outcome="success" if row else "denied",
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Response recommendation unavailable") from exc
    if row is None:
        raise EventServiceError(404, "Response recommendation not found")
    return _recommendation_with_approval(row)


def list_recommendations(*, principal, case_id, limit, offset, request_id, source_ip):
    if "cases:read" not in principal.permissions:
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
                action="response.recommendations.read", resource_type="investigation_case",
                resource_id=case_id, request_id=request_id, source_ip=source_ip,
                outcome="success" if case else "denied",
            )
            if case is not None:
                rows = connection.execute(
                    _RECOMMENDATION_QUERY + " ORDER BY r.recommendation_id LIMIT ? OFFSET ?",
                    (tenant_id, case_id, limit, offset),
                ).fetchall()
                return [_recommendation_with_approval(row) for row in rows]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Response recommendations unavailable") from exc
    raise EventServiceError(404, "Case not found")


def approve(*, principal, case_id, recommendation_id, reason, request_id, source_ip):
    if not {"cases:read", "response:approve"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            recommendation = connection.execute(
                """SELECT recommended_by FROM response_recommendations
                   WHERE tenant_id=? AND case_id=? AND recommendation_id=?""",
                (tenant_id, case_id, recommendation_id),
            ).fetchone()
            if recommendation is None:
                raise EventServiceError(404, "Response recommendation not found")
            author = recommendation["recommended_by"]
            if author == principal.user_id:
                raise EventServiceError(403, "Authors cannot approve their own recommendation")
            approved_at = utc_text(utc_now())
            result = connection.execute(
                """INSERT INTO response_approvals
                   (tenant_id,recommendation_id,recommended_by,approved_by,approved_at,reason)
                   VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,recommendation_id) DO NOTHING""",
                (tenant_id, recommendation_id, author, principal.user_id, approved_at, reason),
            )
            if result.rowcount != 1:
                raise EventServiceError(409, "Recommendation already approved")
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
                action="response.approved", resource_type="response_recommendation",
                resource_id=recommendation_id, request_id=request_id, source_ip=source_ip, reason=reason,
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Response approval unavailable") from exc
    return {"approved_by": principal.user_id, "approved_at": approved_at, "reason": reason}
