"""Tenant-scoped persistence for SENTINEL AI findings.

This module is an internal persistence boundary. Human-facing authorization is
enforced by ``backend.findings.service`` before these functions are called.
"""

import json
import math
import sqlite3
from datetime import UTC, datetime
from uuid import uuid4

from backend.database.connection import get_connection, transaction

SCHEMA_VERSION = "1.0.0"
VALID_STATUSES = {"new", "active", "resolved", "suppressed", "withdrawn"}


class FindingConflictError(ValueError):
    """An idempotency key was reused with different finding content."""


def utc_now():
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _decode(row):
    if row is None:
        return None
    result = dict(row)
    producer = result.pop("producer")
    detector = result.pop("detector")
    detector_version = result.pop("detector_version")
    execution_id = result.pop("execution_id")
    for column, field in (
        ("source_json", "source"), ("severity_json", "severity"),
        ("confidence_json", "confidence"), ("evidence_refs_json", "evidence_refs"),
        ("rationale_json", "rationale"), ("retention_json", "retention"),
    ):
        raw = result.pop(column)
        result[field] = json.loads(raw) if raw is not None else None
    result["source"].setdefault("producer", producer)
    result["source"].setdefault("detector", detector)
    result["source"].setdefault("version", detector_version)
    if execution_id is not None:
        result["source"].setdefault("execution_id", execution_id)
    return result


def _validate_finding_input(*, tenant_id, finding_type, source, summary, severity,
                            idempotency_key, evidence_refs, rationale, confidence,
                            retention):
    bounded_strings = {
        "tenant_id": (tenant_id, 128), "finding_type": (finding_type, 128),
        "summary": (summary, 2000), "idempotency_key": (idempotency_key, 256),
    }
    for name, (value, maximum) in bounded_strings.items():
        if not isinstance(value, str) or not value.strip() or len(value) > maximum:
            raise ValueError(f"{name} must be a non-empty string up to {maximum} characters")
    if not isinstance(source, dict):
        raise ValueError("source must be an object")
    for field in ("producer", "detector", "version"):
        value = source.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 128:
            raise ValueError(f"source.{field} must be a non-empty string up to 128 characters")
    if source.get("execution_id") is not None:
        value = source["execution_id"]
        if not isinstance(value, str) or not value.strip() or len(value) > 128:
            raise ValueError("source.execution_id must be a non-empty string up to 128 characters")
    if not isinstance(severity, dict):
        raise ValueError("severity must be an object")
    if confidence is not None:
        score = confidence.get("value") if isinstance(confidence, dict) else None
        if (not isinstance(score, (int, float)) or isinstance(score, bool)
                or not math.isfinite(score) or not 0 <= score <= 1):
            raise ValueError("confidence.value must be finite and between 0 and 1")
    if not isinstance(evidence_refs, list) or not evidence_refs or len(evidence_refs) > 1000:
        raise ValueError("evidence_refs must be a non-empty list of at most 1000 references")
    for index, reference in enumerate(evidence_refs):
        if not isinstance(reference, dict):
            raise ValueError(f"evidence_refs[{index}] must be an object")
        for field in ("kind", "id", "role"):
            value = reference.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 128:
                raise ValueError(f"evidence_refs[{index}].{field} must be a bounded non-empty string")
    if not isinstance(rationale, dict) or (retention is not None and not isinstance(retention, dict)):
        raise ValueError("rationale must be an object and retention must be an object when supplied")
    for name, value in (("source", source), ("severity", severity), ("confidence", confidence),
                        ("evidence_refs", evidence_refs), ("rationale", rationale),
                        ("retention", retention)):
        if value is not None and len(_json(value).encode("utf-8")) > 65536:
            raise ValueError(f"{name} exceeds the 64 KB size limit")


def _validate_evidence_refs(connection, tenant_id, evidence_refs):
    # Lock the raw row also used to serialize PostgreSQL expiry and hold changes.
    lock = " FOR KEY SHARE OF r" if getattr(connection, "dialect", None) == "postgresql" else ""
    for reference in evidence_refs:
        kind, identifier = reference["kind"], reference["id"]
        if kind == "event":
            exists = connection.execute(
                """SELECT 1 FROM security_events e JOIN raw_event_payloads r
                     ON r.tenant_id=e.tenant_id AND r.evidence_id=e.raw_payload_ref
                   WHERE e.tenant_id=? AND e.event_id=? AND e.record_kind='normalized'""" + lock,
                (tenant_id, identifier),
            ).fetchone()
        elif kind == "evidence":
            exists = connection.execute(
                "SELECT 1 FROM raw_event_payloads r WHERE tenant_id=? AND evidence_id=?" + lock,
                (tenant_id, identifier),
            ).fetchone()
        else:
            raise ValueError(f"unsupported evidence reference kind: {kind}")
        if exists is None:
            raise ValueError(f"evidence reference is unavailable in this tenant: {kind}")


def _same_content(row, values):
    comparable = (
        "finding_type", "source_json", "summary", "severity_json", "confidence_json",
        "evidence_refs_json", "rationale_json", "retention_json",
    )
    return all(row[field] == values[field] for field in comparable)


def create_finding(*, tenant_id, finding_type, source, summary, severity,
                   idempotency_key, evidence_refs, rationale, confidence=None,
                   retention=None, finding_id=None, created_at=None,
                   last_evaluated_at=None, connection=None, return_created=False):
    """Create or retrieve a finding atomically under its tenant-scoped key.

    The targeted ``ON CONFLICT DO NOTHING`` waits for a concurrent PostgreSQL
    insert and then reads its committed row, so duplicate deliveries converge.
    Pass an existing connection to include this write in a caller transaction.
    """
    _validate_finding_input(
        tenant_id=tenant_id, finding_type=finding_type, source=source, summary=summary,
        severity=severity, idempotency_key=idempotency_key, evidence_refs=evidence_refs,
        rationale=rationale, confidence=confidence, retention=retention,
    )
    owned = connection is None
    conn = connection or get_connection()
    finding_id = finding_id or "fin_" + uuid4().hex
    created_at = created_at or utc_now()
    last_evaluated_at = last_evaluated_at or created_at
    values = {
        "finding_type": finding_type, "source_json": _json(source), "summary": summary,
        "severity_json": _json(severity),
        "confidence_json": _json(confidence) if confidence is not None else None,
        "evidence_refs_json": _json(evidence_refs), "rationale_json": _json(rationale),
        "retention_json": _json(retention) if retention is not None else None,
    }
    # Reuse an already-open transaction; SQLite's BEGIN IMMEDIATE is used when
    # this repository owns the transaction, PostgreSQL uses a nested savepoint.
    try:
        if conn.in_transaction:
            return _create_in_transaction(conn, tenant_id, source, idempotency_key,
                                           finding_id, created_at, last_evaluated_at,
                                           values, evidence_refs, return_created)
        with transaction(conn):
            return _create_in_transaction(conn, tenant_id, source, idempotency_key,
                                           finding_id, created_at, last_evaluated_at,
                                           values, evidence_refs, return_created)
    finally:
        if owned:
            conn.close()


def _create_in_transaction(connection, tenant_id, source, idempotency_key,
                           finding_id, created_at, last_evaluated_at,
                           values, evidence_refs, return_created):
    tenant = connection.execute("SELECT 1 FROM tenants WHERE id=?", (tenant_id,)).fetchone()
    if tenant is None:
        raise ValueError("finding tenant does not exist")
    _validate_evidence_refs(connection, tenant_id, evidence_refs)
    cursor = connection.execute(
        """INSERT INTO findings (
               finding_id,tenant_id,schema_version,finding_type,status,created_at,
               status_changed_at,last_evaluated_at,producer,detector,detector_version,execution_id,
               source_json,summary,severity_json,confidence_json,idempotency_key,
               evidence_refs_json,rationale_json,retention_json)
           VALUES(?,?,? ,?,'new',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(tenant_id,producer,detector,detector_version,idempotency_key)
           DO NOTHING""",
        (finding_id, tenant_id, SCHEMA_VERSION, values["finding_type"], created_at,
         created_at, last_evaluated_at, source["producer"], source["detector"], source["version"],
         source.get("execution_id"), values["source_json"], values["summary"],
         values["severity_json"], values["confidence_json"], idempotency_key,
         values["evidence_refs_json"], values["rationale_json"], values["retention_json"]),
    )
    existing = connection.execute(
        """SELECT * FROM findings WHERE tenant_id=? AND producer=? AND detector=?
           AND detector_version=? AND idempotency_key=?""",
        (tenant_id, source["producer"], source["detector"], source["version"], idempotency_key),
    ).fetchone()
    if existing is None:
        raise sqlite3.IntegrityError("finding id conflicts with another record")
    if not _same_content(existing, values):
        raise FindingConflictError("Idempotency key already exists with different finding content")
    result = _decode(existing)
    created = cursor.rowcount == 1
    return (result, created) if return_created else result


def get_finding(tenant_id, finding_id, *, connection=None):
    owned = connection is None
    conn = connection or get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM findings WHERE tenant_id=? AND finding_id=?",
            (tenant_id, finding_id),
        ).fetchone()
        return _decode(row)
    finally:
        if owned:
            conn.close()


def list_findings(tenant_id, *, status=None, limit=50, offset=0, connection=None):
    owned = connection is None
    conn = connection or get_connection()
    try:
        clauses, values = ["tenant_id=?"], [tenant_id]
        if status is not None:
            if status not in VALID_STATUSES:
                raise ValueError("unknown finding status")
            clauses.append("status=?")
            values.append(status)
        rows = conn.execute(
            "SELECT * FROM findings WHERE " + " AND ".join(clauses)
            + " ORDER BY created_at DESC,finding_id DESC LIMIT ? OFFSET ?",
            (*values, limit, offset),
        ).fetchall()
        return [_decode(row) for row in rows]
    finally:
        if owned:
            conn.close()


def list_transitions(tenant_id, finding_id, *, connection=None):
    owned = connection is None
    conn = connection or get_connection()
    try:
        rows = conn.execute(
            """SELECT transition_id,tenant_id,finding_id,from_status,to_status,actor_type,
                      actor_id,reason,authorization_ref,occurred_at
               FROM finding_transitions WHERE tenant_id=? AND finding_id=?
               ORDER BY occurred_at,transition_id""",
            (tenant_id, finding_id),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        if owned:
            conn.close()
