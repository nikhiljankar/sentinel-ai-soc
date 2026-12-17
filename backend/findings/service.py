"""Authorized finding lifecycle and deterministic detection production."""

import sqlite3
import uuid

from backend.database import finding_repository as repository
from backend.database.connection import get_connection, transaction
from backend.events.audit import append_event_audit, deterministic_audit_id
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError

_ALLOWED = {
    "new": {"active", "resolved", "suppressed", "withdrawn"},
    "active": {"resolved", "suppressed", "withdrawn"},
    "resolved": {"active"},
    "suppressed": set(),
    "withdrawn": set(),
}
_DETECTION_ACTOR = "sentinel-detection-engine/1"


def _connection(message):
    try:
        return get_connection()
    except sqlite3.Error as exc:
        raise EventServiceError(503, message) from exc


def _authorize(principal, permission):
    if principal is None or permission not in principal.permissions:
        raise EventServiceError(403, "Insufficient finding permission")
    if not principal.tenant_id or not principal.user_id:
        raise EventServiceError(403, "Finding access requires an authenticated tenant member")


def _audit_read(connection, principal, action, finding_id, request_id, source_ip,
                outcome="success", reason=None):
    append_event_audit(
        connection, tenant_id=principal.tenant_id, actor_type="user",
        actor_id=principal.user_id, action=action, resource_type="finding",
        resource_id=finding_id, request_id=request_id, source_ip=source_ip,
        outcome=outcome, reason=reason,
    )


def list_findings(*, principal, status=None, limit=50, offset=0,
                  request_id=None, source_ip=None):
    _authorize(principal, "findings:read")
    connection = _connection("Finding query unavailable")
    try:
        with transaction(connection):
            rows = repository.list_findings(
                principal.tenant_id, status=status, limit=limit, offset=offset,
                connection=connection,
            )
            _audit_read(connection, principal, "finding.query", None, request_id,
                        source_ip, reason="tenant_finding_query")
        return rows
    except (sqlite3.Error, ValueError) as exc:
        if isinstance(exc, EventServiceError):
            raise
        if isinstance(exc, ValueError):
            raise EventServiceError(422, str(exc)) from exc
        raise EventServiceError(503, "Finding query unavailable") from exc
    finally:
        connection.close()


def get_finding(*, principal, finding_id, request_id=None, source_ip=None):
    _authorize(principal, "findings:read")
    connection = _connection("Finding query unavailable")
    try:
        with transaction(connection):
            record = repository.get_finding(
                principal.tenant_id, finding_id, connection=connection,
            )
            _audit_read(
                connection, principal,
                "finding.read" if record else "finding.read.not_found",
                finding_id, request_id, source_ip,
                outcome="success" if record else "denied",
                reason="tenant_finding_read" if record else "finding_not_found_in_tenant",
            )
        return record
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Finding query unavailable") from exc
    finally:
        connection.close()


def list_history(*, principal, finding_id, request_id=None, source_ip=None):
    _authorize(principal, "findings:read")
    connection = _connection("Finding history unavailable")
    try:
        with transaction(connection):
            record = repository.get_finding(
                principal.tenant_id, finding_id, connection=connection,
            )
            _audit_read(
                connection, principal,
                "finding.history.read" if record else "finding.history.not_found",
                finding_id, request_id, source_ip,
                outcome="success" if record else "denied",
                reason="finding_transition_history" if record else "finding_not_found_in_tenant",
            )
            rows = (repository.list_transitions(
                principal.tenant_id, finding_id, connection=connection,
            ) if record else None)
        if rows is None:
            raise EventServiceError(404, "Finding not found")
        return rows
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Finding history unavailable") from exc
    finally:
        connection.close()


def transition_finding(*, principal, finding_id, to_status, reason,
                       request_id=None, source_ip=None, reopen=False):
    _authorize(principal, "findings:manage")
    if to_status not in repository.VALID_STATUSES:
        raise EventServiceError(422, "Unknown finding status")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise EventServiceError(422, "A bounded transition reason is required")
    if reopen and to_status != "active":
        raise EventServiceError(422, "Reopen must transition a finding to active")

    connection = _connection("Finding transition unavailable")
    failure = None
    updated = None
    try:
        with transaction(connection):
            lock = " FOR UPDATE" if getattr(connection, "dialect", None) == "postgresql" else ""
            row = connection.execute(
                "SELECT status FROM findings WHERE tenant_id=? AND finding_id=?" + lock,
                (principal.tenant_id, finding_id),
            ).fetchone()
            if row is None:
                _audit_read(connection, principal, "finding.transition.denied", finding_id,
                            request_id, source_ip, outcome="denied",
                            reason="finding_not_found_in_tenant")
                failure = EventServiceError(404, "Finding not found")
            else:
                current = row["status"]
                allowed = to_status in _ALLOWED[current]
                if current == "resolved" and to_status == "active":
                    allowed = reopen
                if not allowed:
                    _audit_read(
                        connection, principal, "finding.transition.denied", finding_id,
                        request_id, source_ip, outcome="denied",
                        reason=f"invalid_transition_{current}_to_{to_status}",
                    )
                    failure = EventServiceError(
                        409, f"Invalid finding transition from {current} to {to_status}"
                    )
                else:
                    now = utc_text(utc_now())
                    transition_id = "ftr_" + uuid.uuid4().hex
                    connection.execute(
                        """INSERT INTO finding_transitions
                           (tenant_id,transition_id,finding_id,from_status,to_status,
                            actor_type,actor_id,reason,authorization_ref,occurred_at)
                           VALUES(?,?,?,?,?,'user',?,?,?,?)""",
                        (principal.tenant_id, transition_id, finding_id, current,
                         to_status, principal.user_id, reason.strip(), request_id, now),
                    )
                    action = "finding.reopened" if reopen else "finding.transitioned"
                    append_event_audit(
                        connection, tenant_id=principal.tenant_id, actor_type="user",
                        actor_id=principal.user_id, action=action,
                        resource_type="finding", resource_id=finding_id,
                        request_id=request_id, source_ip=source_ip,
                        reason=f"transition_{current}_to_{to_status}: {reason.strip()}",
                        audit_id=deterministic_audit_id("finding-transition", principal.tenant_id,
                                                        transition_id),
                    )
                    cursor = connection.execute(
                        "UPDATE findings SET status=?,status_changed_at=? "
                        "WHERE tenant_id=? AND finding_id=? AND status=?",
                        (to_status, now, principal.tenant_id, finding_id, current),
                    )
                    if cursor.rowcount != 1:
                        raise EventServiceError(
                            409, "Finding state changed; retry the transition"
                        )
                    updated = repository.get_finding(
                        principal.tenant_id, finding_id, connection=connection,
                    )
        if failure:
            raise failure
        return updated
    except sqlite3.IntegrityError as exc:
        raise EventServiceError(409, "Finding transition conflicts with current state") from exc
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Finding transition unavailable") from exc
    finally:
        connection.close()


def create_detection_finding(connection, *, tenant_id, event_id, evidence_id,
                             rule, matched_clauses, detected_at):
    """Create an idempotent analytic assertion inside detection's transaction."""
    rule_version = str(rule.version)
    finding, created = repository.create_finding(
        tenant_id=tenant_id,
        finding_type=f"sentinel.detection.{rule.rule_id}",
        source={"producer": _DETECTION_ACTOR, "detector": rule.rule_id,
                "version": rule_version, "execution_id": event_id},
        summary=f"Detection rule matched: {rule.title}",
        severity={"source_value": rule.alert_severity,
                  "normalized": rule.alert_severity,
                  "mapping": f"{rule.rule_id}/{rule_version}"},
        confidence=None,
        idempotency_key=f"event:{event_id}",
        evidence_refs=[
            {"kind": "event", "id": event_id, "role": "supporting"},
            {"kind": "evidence", "id": evidence_id, "role": "raw_source"},
        ],
        rationale={"engine": "sentinel-detection-engine/1", "rule_id": rule.rule_id,
                   "rule_version": rule.version, "description": rule.description,
                   "matched_conditions": matched_clauses,
                   "uncertainty": "A rule match is a review signal, not a conclusion of malicious intent."},
        created_at=detected_at, last_evaluated_at=detected_at,
        connection=connection, return_created=True,
    )
    if created:
        connection.execute(
            """INSERT INTO finding_transitions
               (tenant_id,transition_id,finding_id,from_status,to_status,
                actor_type,actor_id,reason,authorization_ref,occurred_at)
               VALUES(?,?,?,NULL,'new','system',?,?,?,?)""",
            (tenant_id, "ftr_" + uuid.uuid4().hex, finding["finding_id"],
             _DETECTION_ACTOR, "Created by deterministic rule evaluation", None, detected_at),
        )
        append_event_audit(
            connection, tenant_id=tenant_id, actor_type="system", actor_id=_DETECTION_ACTOR,
            action="finding.created", resource_type="finding", resource_id=finding["finding_id"],
            reason=f"rule={rule.rule_id} version={rule.version} matched",
            audit_id=deterministic_audit_id("finding-created", tenant_id,
                                            finding["finding_id"]),
        )
    return finding


def link_finding_to_alert(connection, *, tenant_id, alert_id, finding_id, linked_at,
                          relation_role="primary", actor_id=_DETECTION_ACTOR,
                          actor_type="system", reason=None, request_id=None,
                          source_ip=None):
    cursor = connection.execute(
        """INSERT INTO detection_alert_findings
           (tenant_id,alert_id,finding_id,relation_role,linked_at)
           VALUES(?,?,?,?,?)
           ON CONFLICT(tenant_id,alert_id,finding_id) DO NOTHING""",
        (tenant_id, alert_id, finding_id, relation_role, linked_at),
    )
    if cursor.rowcount == 1:
        append_event_audit(
            connection, tenant_id=tenant_id, actor_type=actor_type, actor_id=actor_id,
            action="finding.alert.linked", resource_type="detection_alert",
            resource_id=alert_id, reason=reason or f"finding_id={finding_id}",
            request_id=request_id, source_ip=source_ip,
            audit_id=deterministic_audit_id("finding-alert-link", tenant_id,
                                            alert_id, finding_id),
        )
    return cursor.rowcount == 1
