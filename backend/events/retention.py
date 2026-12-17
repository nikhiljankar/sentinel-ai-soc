"""Tenant-scoped retention and data lifecycle for security events and evidence.

Implements P2.8: retention classes, legal hold, archival/deletion with audit,
and tenant-scoped data lifecycle operations. Raw evidence and normalized events
carry a ``retention_class`` column; this service interprets that class against
tenant-configured retention policies and enforces deletion/hold boundaries.

All operations are tenant-scoped and auditable. Deletion is append-only in the
sense that every retention action produces an audit record; deleted rows are
physically removed only when no legal hold applies and the retention TTL has
expired.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from backend.database.connection import get_connection, transaction
from backend.database.retention_schema import MANAGE_GRANT, REFERENCED_EVENT, finding_references
from backend.events.audit import append_event_audit

DEFAULT_RETENTION_CLASS = "security_telemetry_default"
DEFAULT_TTL_DAYS = 90


class RetentionError(Exception):
    """Retention service failure."""


class RetentionAuthorizationError(RetentionError):
    """The caller lacks current tenant retention authority."""


class RetentionEvidenceNotFound(RetentionError):
    """The evidence does not exist in the authorized tenant."""


def _utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _now_text() -> str:
    return _utc_text(datetime.now(UTC))


class RetentionPolicy:
    def __init__(self, *, tenant_id, policy_id, retention_class, description,
                 ttl_days, legal_hold_required, created_at, updated_at):
        self.tenant_id = tenant_id
        self.policy_id = policy_id
        self.retention_class = retention_class
        self.description = description
        self.ttl_days = ttl_days
        self.legal_hold_required = bool(legal_hold_required)
        self.created_at = created_at
        self.updated_at = updated_at

    def as_dict(self):
        return {
            "policy_id": self.policy_id,
            "tenant_id": self.tenant_id,
            "retention_class": self.retention_class,
            "description": self.description,
            "ttl_days": self.ttl_days,
            "legal_hold_required": self.legal_hold_required,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _connection(message):
    try:
        return get_connection()
    except sqlite3.Error as exc:
        raise RetentionError(message) from exc


def _row_to_policy(row):
    if row is None:
        return None
    return RetentionPolicy(
        tenant_id=row["tenant_id"], policy_id=row["policy_id"],
        retention_class=row["retention_class"], description=row["description"],
        ttl_days=row["ttl_days"], legal_hold_required=row["legal_hold_required"],
        created_at=row["created_at"], updated_at=row["updated_at"],
    )


def get_retention_policy(tenant_id, retention_class, *, connection=None):
    """Return the tenant-scoped retention policy for a class, or None."""
    owned = connection is None
    conn = connection or get_connection()
    try:
        row = conn.execute(
            """SELECT * FROM retention_policies
               WHERE tenant_id=? AND retention_class=?
               ORDER BY updated_at DESC LIMIT 1""",
            (tenant_id, retention_class),
        ).fetchone()
        return _row_to_policy(row)
    finally:
        if owned:
            conn.close()


def set_retention_policy(*, tenant_id, retention_class, description=None,
                         ttl_days, legal_hold_required=False, request_id=None,
                         source_ip=None, actor_id=None, actor_type="operator",
                         connection=None):
    """Create or update a tenant-scoped retention policy."""
    if not isinstance(tenant_id, str) or not tenant_id:
        raise RetentionError("tenant_id is required")
    if not isinstance(retention_class, str) or not retention_class:
        raise RetentionError("retention_class is required")
    if not isinstance(ttl_days, int) or isinstance(ttl_days, bool) or ttl_days < 1:
        raise RetentionError("ttl_days must be a positive integer")
    if description is not None and (not isinstance(description, str) or len(description) > 1000):
        raise RetentionError("description must be a string of at most 1000 characters")

    import uuid as _uuid

    owned = connection is None
    conn = connection or get_connection()
    try:
        with transaction(conn):
            now = _now_text()
            policy_id = "rpol_" + _uuid.uuid4().hex
            conn.execute(
                """INSERT INTO retention_policies
                   (tenant_id,policy_id,retention_class,description,ttl_days,
                    legal_hold_required,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?)
                   ON CONFLICT(tenant_id,retention_class)
                   DO UPDATE SET
                     policy_id=excluded.policy_id,
                     description=excluded.description,
                     ttl_days=excluded.ttl_days,
                     legal_hold_required=excluded.legal_hold_required,
                     updated_at=excluded.updated_at""",
                (tenant_id, policy_id, retention_class, description or "",
                 ttl_days, 1 if legal_hold_required else 0, now, now),
            )
            append_event_audit(
                conn, tenant_id=tenant_id, actor_type=actor_type, actor_id=actor_id or "system",
                action="retention.policy.updated", resource_type="retention_policy",
                resource_id=retention_class, request_id=request_id, source_ip=source_ip,
                outcome="success",
                reason=json.dumps({
                    "retention_class": retention_class,
                    "ttl_days": ttl_days,
                    "legal_hold_required": legal_hold_required,
                }),
            )
        return get_retention_policy(tenant_id, retention_class, connection=conn)
    except sqlite3.Error as exc:
        raise RetentionError(f"retention policy update failed: {exc}") from exc
    finally:
        if owned:
            conn.close()


def list_retention_policies(tenant_id, *, connection=None):
    """List all retention policies for a tenant."""
    owned = connection is None
    conn = connection or get_connection()
    try:
        rows = conn.execute(
            """SELECT * FROM retention_policies
               WHERE tenant_id=? ORDER BY retention_class""",
            (tenant_id,),
        ).fetchall()
        return [_row_to_policy(row).as_dict() for row in rows]
    finally:
        if owned:
            conn.close()


def _ttl_for_class(tenant_id, retention_class, *, connection):
    policy = get_retention_policy(tenant_id, retention_class, connection=connection)
    if policy is not None:
        return policy.ttl_days
    return DEFAULT_TTL_DAYS


def _legal_hold_required_for_class(tenant_id, retention_class, *, connection):
    policy = get_retention_policy(tenant_id, retention_class, connection=connection)
    if policy is not None:
        return policy.legal_hold_required
    return False


def _authorize(connection, tenant_id, principal):
    if (principal is None or principal.tenant_id != tenant_id
            or "tenant:manage" not in principal.permissions):
        raise RetentionAuthorizationError("retention authorization required")
    if getattr(connection, "dialect", None) != "postgresql":
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RetentionError("retention requires SQLite foreign key enforcement")
        authorized = connection.execute(
            MANAGE_GRANT.format(tenant="?", actor="?"), (tenant_id, principal.user_id),
        ).fetchone()
        if authorized is None:
            raise RetentionAuthorizationError("retention authorization required")


@contextmanager
def _sqlite_retention_scope(connection, action, tenant_id, evidence_id):
    scope = (action, tenant_id, evidence_id)
    connection.create_function("sentinel_retention_allowed", 3, lambda *args: int(args == scope))
    try:
        yield
    finally:
        connection.create_function("sentinel_retention_allowed", 3, lambda *_: 0)


def _sqlite_action(connection, tenant_id, evidence_id, action, principal, request_id, source_ip):
    linked_finding = finding_references(postgresql=False, tenant="r.tenant_id", evidence="r.evidence_id")
    raw = connection.execute(
        f"""SELECT COALESCE(h.held=1,r.legal_hold='1') AS held,
                  julianday(r.collected_at) < julianday('now') - COALESCE(p.ttl_days,90) AS expired,
                  CASE WHEN ?='expired' THEN {linked_finding} ELSE 0 END AS linked
           FROM raw_event_payloads r LEFT JOIN evidence_legal_holds h
             ON h.tenant_id=r.tenant_id AND h.evidence_id=r.evidence_id
           LEFT JOIN retention_policies p
             ON p.tenant_id=r.tenant_id AND p.retention_class=r.retention_class
           WHERE r.tenant_id=? AND r.evidence_id=?""",
        (action, tenant_id, evidence_id),
    ).fetchone()
    if raw is None:
        return -1
    deleted = 0
    if action == "expired":
        if raw[0] or not raw[1] or raw[2] or connection.execute(
            f"""SELECT 1 FROM security_events e LEFT JOIN retention_policies p
                ON p.tenant_id=e.tenant_id AND p.retention_class=e.retention_class
                WHERE e.tenant_id=? AND e.raw_payload_ref=? AND (
                  COALESCE(julianday(e.ingested_at) < julianday('now') - COALESCE(p.ttl_days,90),0)=0
                  OR {REFERENCED_EVENT}
                ) LIMIT 1""", (tenant_id, evidence_id),
        ).fetchone():
            return -1
        connection.execute("SAVEPOINT expire_evidence")
        try:
            with _sqlite_retention_scope(connection, "expire", tenant_id, evidence_id):
                deleted = connection.execute(
                    "DELETE FROM security_events WHERE tenant_id=? AND raw_payload_ref=?",
                    (tenant_id, evidence_id),
                ).rowcount
                connection.execute(
                    "DELETE FROM evidence_legal_holds WHERE tenant_id=? AND evidence_id=?",
                    (tenant_id, evidence_id),
                )
                connection.execute(
                    "DELETE FROM raw_event_payloads WHERE tenant_id=? AND evidence_id=?",
                    (tenant_id, evidence_id),
                )
        except sqlite3.IntegrityError as exc:
            connection.execute("ROLLBACK TO expire_evidence")
            if exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
                raise
            return -1
        finally:
            connection.execute("RELEASE expire_evidence")
    else:
        with _sqlite_retention_scope(connection, "hold", tenant_id, evidence_id):
            connection.execute(
                """INSERT INTO evidence_legal_holds(tenant_id,evidence_id,held) VALUES(?,?,?)
                   ON CONFLICT(tenant_id,evidence_id) DO UPDATE SET held=excluded.held""",
                (tenant_id, evidence_id, int(action == "set")),
            )
    append_event_audit(
        connection, tenant_id=tenant_id, actor_type="user", actor_id=principal.user_id,
        action=("retention.evidence.expired" if action == "expired" else f"retention.legal_hold.{action}"),
        resource_type="evidence", resource_id=evidence_id, request_id=request_id,
        source_ip=source_ip, reason=json.dumps({"events_deleted": deleted}),
    )
    return deleted


def _retention_action(connection, tenant_id, evidence_id, action, principal, request_id, source_ip):
    if getattr(connection, "dialect", None) == "postgresql":
        try:
            return connection.execute(
                "SELECT sentinel_retention_action(?,?,?,?,?)",
                (tenant_id, evidence_id, action, request_id, source_ip),
            ).fetchone()[0]
        except sqlite3.DatabaseError as exc:
            if getattr(exc.__cause__, "sqlstate", None) == "42501":
                raise RetentionAuthorizationError("retention authorization required") from exc
            raise
    return _sqlite_action(connection, tenant_id, evidence_id, action, principal, request_id, source_ip)


def set_legal_hold(*, tenant_id, evidence_id, hold=True, principal=None,
                   request_id=None, source_ip=None, connection=None):
    """Place or release a tenant hold without modifying immutable payload metadata."""
    owned = connection is None
    conn = connection or get_connection()
    try:
        with transaction(conn):
            _authorize(conn, tenant_id, principal)
            result = _retention_action(
                conn, tenant_id, evidence_id, "set" if hold else "released",
                principal, request_id, source_ip,
            )
            if result < 0:
                raise RetentionEvidenceNotFound("evidence not found in this tenant")
        return {"tenant_id": tenant_id, "evidence_id": evidence_id, "legal_hold": bool(hold)}
    finally:
        if owned:
            conn.close()


def apply_retention(*, tenant_id, principal=None, connection=None, request_id=None, source_ip=None):
    """Expire one tenant's eligible evidence and its unreferenced event records."""
    owned = connection is None
    conn = connection or get_connection()
    try:
        with transaction(conn):
            _authorize(conn, tenant_id, principal)
            deleted_events = deleted_evidence = 0
            now = datetime.now(UTC)
            candidates = conn.execute(
                """SELECT r.evidence_id,r.collected_at,COALESCE(p.ttl_days,90) AS ttl_days
                   FROM raw_event_payloads r LEFT JOIN retention_policies p
                     ON p.tenant_id=r.tenant_id AND p.retention_class=r.retention_class
                   WHERE r.tenant_id=? ORDER BY r.evidence_id""", (tenant_id,),
            ).fetchall()
            for evidence_id, collected_at, ttl_days in candidates:
                try:
                    collected = datetime.fromisoformat(collected_at)
                    if collected.tzinfo is None:
                        collected = collected.replace(tzinfo=UTC)
                except (ValueError, TypeError):
                    continue
                if collected >= now - timedelta(days=ttl_days):
                    continue
                result = _retention_action(
                    conn, tenant_id, evidence_id, "expired", principal, request_id, source_ip,
                )
                if result >= 0:
                    deleted_events += result
                    deleted_evidence += 1
            return {"deleted_events": deleted_events, "deleted_evidence": deleted_evidence,
                    "audited": deleted_evidence}
    finally:
        if owned:
            conn.close()


def inspect_evidence_protection(*, tenant_id, evidence_id, principal, connection=None):
    """Explain known retention blockers without changing evidence or reference state."""
    owned = connection is None
    conn = connection or get_connection()
    try:
        with transaction(conn):
            _authorize(conn, tenant_id, principal)
            postgres = getattr(conn, "dialect", None) == "postgresql"
            if postgres and conn.execute(
                MANAGE_GRANT.format(tenant="?", actor="?"), (tenant_id, principal.user_id),
            ).fetchone() is None:
                raise RetentionAuthorizationError("retention authorization required")

            def finding(historical):
                return finding_references(
                    postgresql=postgres, tenant="r.tenant_id", evidence="r.evidence_id",
                    historical=historical,
                )

            row = conn.execute(
                f"""SELECT COALESCE(h.held=1,r.legal_hold='1'),
                           {finding(False)}, {finding(True)},
                           EXISTS (SELECT 1 FROM security_events e
                               JOIN correlation_group_members m
                                 ON m.tenant_id=e.tenant_id AND m.event_id=e.event_id
                               JOIN correlation_groups g
                                 ON g.tenant_id=m.tenant_id AND g.group_id=m.group_id
                               WHERE e.tenant_id=r.tenant_id AND e.raw_payload_ref=r.evidence_id
                                 AND g.status='open'),
                           EXISTS (SELECT 1 FROM security_events e
                               JOIN correlation_group_members m
                                 ON m.tenant_id=e.tenant_id AND m.event_id=e.event_id
                               JOIN correlation_groups g
                                 ON g.tenant_id=m.tenant_id AND g.group_id=m.group_id
                               WHERE e.tenant_id=r.tenant_id AND e.raw_payload_ref=r.evidence_id
                                 AND g.status='closed'),
                           EXISTS (SELECT 1 FROM security_events e
                               WHERE e.tenant_id=r.tenant_id AND e.raw_payload_ref=r.evidence_id
                                 AND EXISTS (SELECT 1 FROM detection_alerts d
                                     WHERE d.tenant_id=e.tenant_id AND d.event_id=e.event_id)),
                           EXISTS (SELECT 1 FROM security_events e
                               WHERE e.tenant_id=r.tenant_id AND e.raw_payload_ref=r.evidence_id
                                 AND EXISTS (SELECT 1 FROM event_outbox o
                                     WHERE o.tenant_id=e.tenant_id AND o.event_id=e.event_id)),
                           EXISTS (SELECT 1 FROM security_events e
                               WHERE e.tenant_id=r.tenant_id AND e.raw_payload_ref=r.evidence_id
                                 AND EXISTS (SELECT 1 FROM correlation_outbox o
                                     WHERE o.tenant_id=e.tenant_id AND o.event_id=e.event_id))
                    FROM raw_event_payloads r LEFT JOIN evidence_legal_holds h
                      ON h.tenant_id=r.tenant_id AND h.evidence_id=r.evidence_id
                    WHERE r.tenant_id=? AND r.evidence_id=?""",
                (tenant_id, evidence_id),
            ).fetchone()
            if row is None:
                raise RetentionEvidenceNotFound("evidence not found in this tenant")
            reasons = (
                "legal_hold", "operational_finding", "historical_finding",
                "open_correlation_group", "closed_correlation_group",
                "detection_alert", "event_outbox", "correlation_outbox",
            )
            return {"evidence_id": evidence_id,
                    "protection_reasons": [reason for reason, present in zip(reasons, row) if present]}
    finally:
        if owned:
            conn.close()


def retention_summary(*, tenant_id, connection=None):
    """Return a tenant-scoped retention summary."""
    owned = connection is None
    conn = connection or get_connection()
    try:
        now = datetime.now(UTC)
        rows = []
        classes = [row[0] for row in conn.execute(
            """SELECT DISTINCT retention_class FROM security_events WHERE tenant_id=?
               UNION
               SELECT DISTINCT retention_class FROM raw_event_payloads WHERE tenant_id=?""",
            (tenant_id, tenant_id),
        ).fetchall()]

        for retention_class in classes:
            ttl_days = _ttl_for_class(tenant_id, retention_class, connection=conn)
            hold_required = _legal_hold_required_for_class(tenant_id, retention_class, connection=conn)
            cutoff = _utc_text(now - timedelta(days=ttl_days))

            total = conn.execute(
                """SELECT COUNT(*) FROM security_events
                   WHERE tenant_id=? AND retention_class=? AND record_kind='normalized'""",
                (tenant_id, retention_class),
            ).fetchone()[0]

            expired = conn.execute(
                """SELECT COUNT(*) FROM security_events
                   WHERE tenant_id=? AND retention_class=? AND record_kind='normalized'
                     AND ingested_at < ?""",
                (tenant_id, retention_class, cutoff),
            ).fetchone()[0]

            under_hold, expired_under_hold = conn.execute(
                """SELECT COUNT(DISTINCT e.event_id),
                          COUNT(DISTINCT CASE WHEN e.ingested_at < ? THEN e.event_id END)
                   FROM security_events e
                   JOIN raw_event_payloads r ON r.tenant_id=e.tenant_id
                     AND r.evidence_id=e.raw_payload_ref
                   LEFT JOIN evidence_legal_holds h ON h.tenant_id=r.tenant_id
                     AND h.evidence_id=r.evidence_id
                   WHERE e.tenant_id=? AND e.retention_class=?
                     AND e.record_kind='normalized' AND COALESCE(h.held=1,r.legal_hold='1')""",
                (cutoff, tenant_id, retention_class),
            ).fetchone()

            policy = get_retention_policy(tenant_id, retention_class, connection=conn)
            rows.append({
                "retention_class": retention_class,
                "ttl_days": ttl_days,
                "legal_hold_required": hold_required,
                "policy": policy.as_dict() if policy else None,
                "total_events": total,
                "expired_events": expired,
                "retained_legal_hold": under_hold,
                "eligible_for_deletion": max(0, expired - expired_under_hold),
            })
        return {"tenant_id": tenant_id, "classes": rows}
    finally:
        if owned:
            conn.close()
