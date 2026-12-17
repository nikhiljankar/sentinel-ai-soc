"""Append-only human assessment of whether an investigation qualifies as an incident."""

import json
import sqlite3

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError

RUBRIC_VERSION = "1"


def _severity(compromise, business_impact):
    if compromise == "confirmed" and business_impact == "material":
        return "critical"
    if compromise == "confirmed" or business_impact == "material":
        return "high"
    if compromise == "suspected":
        return "medium"
    if business_impact == "limited":
        return "low"
    return "info"


def _check_case(connection, tenant, case_id):
    if connection.execute(
        "SELECT 1 FROM investigation_cases WHERE tenant_id=? AND case_id=?", (tenant, case_id),
    ).fetchone() is None:
        raise EventServiceError(404, "Case not found")


def record_decision(*, principal, case_id, revision, rubric_version, compromise,
                    business_impact, investigation_priority, evidence_refs, rationale, request_id, source_ip):
    if not {"cases:read", "cases:classify", "alerts:read"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    if rubric_version != RUBRIC_VERSION:
        raise EventServiceError(409, "Incident rubric version is unavailable")

    tenant = principal.tenant_id
    severity = _severity(compromise, business_impact)
    is_incident = severity in ("high", "critical")
    next_revision = revision + 1
    decided_at = utc_text(utc_now())
    try:
        with get_database_backend().transaction() as connection:
            _check_case(connection, tenant, case_id)
            latest = connection.execute(
                """SELECT COALESCE(MAX(revision),0) FROM case_incident_decisions
                   WHERE tenant_id=? AND case_id=?""",
                (tenant, case_id),
            ).fetchone()[0]
            if latest != revision:
                raise EventServiceError(409, "Incident decision revision has changed")

            refs = set(evidence_refs)
            parameters = ",".join("?" for _ in refs)
            linked = connection.execute(
                """SELECT DISTINCT e.raw_payload_ref FROM investigation_case_alerts c
                   JOIN detection_alerts a ON a.tenant_id=c.tenant_id AND a.alert_id=c.alert_id
                   JOIN security_events e ON e.tenant_id=a.tenant_id AND e.event_id=a.event_id
                   WHERE c.tenant_id=? AND c.case_id=?
                   AND e.raw_payload_ref IN (""" + parameters + ")",
                (tenant, case_id, *refs),
            ).fetchall()
            if {row[0] for row in linked} != refs:
                raise EventServiceError(422, "Evidence must belong to an alert linked to this case")

            result = connection.execute(
                """INSERT INTO case_incident_decisions
                   (tenant_id,case_id,revision,rubric_version,compromise,business_impact,investigation_priority,severity,
                    is_incident,evidence_json,rationale,decided_by,decided_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id,case_id,revision) DO NOTHING""",
                (tenant, case_id, next_revision, rubric_version, compromise, business_impact, investigation_priority,
                 severity, int(is_incident), json.dumps(evidence_refs), rationale, principal.user_id, decided_at),
            )
            if result.rowcount != 1:
                raise EventServiceError(409, "Incident decision revision has changed")
            append_event_audit(
                connection, tenant_id=tenant, actor_type="user", actor_id=principal.user_id,
                action="case.incident.reviewed", resource_type="investigation_case", resource_id=case_id,
                request_id=request_id, source_ip=source_ip,
                reason=f"Incident decision revision {next_revision}, rubric {rubric_version}: {rationale}",
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Incident classification unavailable") from exc
    return {"revision": next_revision, "rubric_version": rubric_version, "compromise": compromise,
            "business_impact": business_impact, "investigation_priority": investigation_priority,
            "severity": severity, "is_incident": is_incident,
            "evidence_refs": evidence_refs, "rationale": rationale, "decided_by": principal.user_id,
            "decided_at": decided_at}


def decision_history(*, principal, case_id, limit, offset, request_id, source_ip):
    if not {"cases:read", "alerts:read"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            _check_case(connection, tenant, case_id)
            rows = connection.execute(
                """SELECT revision,rubric_version,compromise,business_impact,investigation_priority,severity,is_incident,
                          evidence_json,rationale,decided_by,decided_at
                   FROM case_incident_decisions WHERE tenant_id=? AND case_id=?
                   ORDER BY revision DESC LIMIT ? OFFSET ?""",
                (tenant, case_id, limit, offset),
            ).fetchall()
            append_event_audit(
                connection, tenant_id=tenant, actor_type="user", actor_id=principal.user_id,
                action="case.incident.history.read", resource_type="investigation_case", resource_id=case_id,
                request_id=request_id, source_ip=source_ip,
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Incident classification unavailable") from exc
    history = []
    for row in rows:
        decision = dict(row)
        decision["evidence_refs"] = json.loads(decision.pop("evidence_json"))
        decision["is_incident"] = bool(decision["is_incident"])
        history.append(decision)
    return history
