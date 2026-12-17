"""Correlation rule lifecycle, group identity and event processing.

Correlation is an independently testable, tenant-isolated, asynchronous
capability. It operates on persisted canonical security events and never
creates Findings, Alerts, Cases or Incidents. Published rule versions are
immutable; group identity is stable across membership changes.
"""
import hashlib
import json
import sqlite3
import uuid
from datetime import UTC, datetime

from backend.correlation import engine
from backend.correlation import rules as rule_module
from backend.correlation.rules import (
    CorrelationRule,
    validate_rule_version,
)
from backend.database.connection import get_connection, transaction
from backend.events.audit import append_event_audit, deterministic_audit_id
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError

_ACTOR = "sentinel-correlation-engine/1"
_MAX_FILTER_LENGTH = 64


def _open(message):
    try:
        return get_connection()
    except sqlite3.Error as exc:
        raise EventServiceError(503, message) from exc


def _audit(connection, *, tenant_id, action, resource_type, resource_id=None,
           request_id=None, source_ip=None, outcome="success", reason=None,
           actor_type="system", actor_id=_ACTOR, audit_id=None):
    append_event_audit(
        connection, tenant_id=tenant_id, actor_type=actor_type, actor_id=actor_id,
        action=action, resource_type=resource_type, resource_id=resource_id,
        request_id=request_id, source_ip=source_ip, outcome=outcome, reason=reason,
        audit_id=audit_id,
    )


def _now_text():
    return utc_text(utc_now())


def _rule_dict(rule, version=None):
    result = {
        "rule_id": rule.rule_id, "name": rule.name, "description": rule.description,
        "enabled": rule.enabled,
    }
    if version is not None:
        result["version"] = version
    return result


def _version_dict(row, configuration):
    return {
        "rule_id": row["rule_id"], "version": row["version"], "status": row["status"],
        "configuration": configuration, "correlation_type": row["correlation_type"],
        "grouping_mode": row["grouping_mode"], "severity": row["severity"],
        "created_at": row["created_at"], "published_at": row["published_at"],
        "created_by": row["created_by"],
    }


def create_rule_version(connection, *, tenant_id, rule_id, name, description, version,
                        configuration, status="draft", created_by):
    """Create or update a logical rule and insert one immutable rule version.

    Returns (rule, version, created). A new logical rule is created on first
    use; subsequent versions update the mutable rule metadata only.
    """
    rule = CorrelationRule(rule_id=rule_id, name=name, description=description, enabled=True)
    if not isinstance(configuration, dict):
        raise ValueError(f"{rule_id}: configuration must be an object")
    grouping = configuration.get("grouping")
    correlation_type = configuration.get("correlation_type")
    grouping_mode = grouping.get("mode") if isinstance(grouping, dict) else None
    severity = configuration.get("severity")
    validate_rule_version(rule, version, status, configuration, correlation_type,
                          grouping_mode, severity, created_by)
    configuration_text = json.dumps(configuration, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False)
    now = _now_text()
    existing = connection.execute(
        "SELECT 1 FROM correlation_rules WHERE tenant_id=? AND rule_id=?",
        (tenant_id, rule_id),
    ).fetchone()
    if existing is None:
        connection.execute(
            """INSERT INTO correlation_rules
               (tenant_id,rule_id,name,description,enabled,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?)""",
            (tenant_id, rule_id, name, description, 1, now, now),
        )
        created_rule = True
    else:
        connection.execute(
            """UPDATE correlation_rules SET name=?, description=?, updated_at=?
               WHERE tenant_id=? AND rule_id=?""",
            (name, description, now, tenant_id, rule_id),
        )
        created_rule = False
    connection.execute(
        """INSERT INTO correlation_rule_versions
           (tenant_id,rule_id,version,status,configuration_json,correlation_type,
            grouping_mode,severity,created_at,published_at,created_by)
           VALUES(?,?,?,?,?,?,?,?,?,NULL,?)""",
        (tenant_id, rule_id, version, status, configuration_text, correlation_type,
         grouping_mode, severity, now, created_by),
    )
    _audit(
        connection, tenant_id=tenant_id, action="correlation.rule.version_created",
        resource_type="correlation_rule", resource_id=rule_id,
        reason=f"version={version} status={status} created_by={created_by}",
    )
    return rule, _version_dict(
        connection.execute(
            "SELECT * FROM correlation_rule_versions WHERE tenant_id=? AND rule_id=? AND version=?",
            (tenant_id, rule_id, version),
        ).fetchone(), configuration,
    ), created_rule


def publish_rule_version(connection, *, tenant_id, rule_id, version, actor_id):
    """Publish a draft version and supersede any previously published version.

    Published versions are immutable; a published rule is never silently
    overwritten. Only one published version may exist per logical rule.
    """
    row = connection.execute(
        """SELECT v.rule_id,v.version,v.status,v.configuration_json,v.correlation_type,
                  v.grouping_mode,v.severity,v.created_at,v.published_at,v.created_by,
                  r.name,r.description
           FROM correlation_rule_versions v
           JOIN correlation_rules r ON r.tenant_id=v.tenant_id AND r.rule_id=v.rule_id
           WHERE v.tenant_id=? AND v.rule_id=? AND v.version=?""",
        (tenant_id, rule_id, version),
    ).fetchone()
    if row is None:
        raise EventServiceError(404, "Rule version not found")
    if row["status"] == "published":
        raise EventServiceError(409, "Rule version is already published")
    now = _now_text()
    configuration = json.loads(row["configuration_json"])
    rule_module.validate_rule_version(
        CorrelationRule(rule_id=rule_id, name=row["name"], description=row["description"], enabled=True),
        version, "published", configuration, row["correlation_type"],
        row["grouping_mode"], row["severity"], actor_id,
    )
    connection.execute(
        """UPDATE correlation_rule_versions SET status='superseded'
           WHERE tenant_id=? AND rule_id=? AND status='published' AND version<>?""",
        (tenant_id, rule_id, version),
    )
    connection.execute(
        """UPDATE correlation_rule_versions SET status='published',published_at=?
           WHERE tenant_id=? AND rule_id=? AND version=?""",
        (now, tenant_id, rule_id, version),
    )
    _audit(
        connection, tenant_id=tenant_id, action="correlation.rule.published",
        resource_type="correlation_rule", resource_id=rule_id,
        actor_type="user", actor_id=actor_id,
        reason=f"version={version} superseded_previous_published",
    )
    return _version_dict(row, configuration) | {"status": "published", "published_at": now}


def _set_rule_enabled(connection, tenant_id, rule_id, enabled, actor_id):
    row = connection.execute(
        "SELECT enabled FROM correlation_rules WHERE tenant_id=? AND rule_id=?", (tenant_id, rule_id)
    ).fetchone()
    if row is None:
        raise EventServiceError(404, "Rule not found")
    if row["enabled"] == (1 if enabled else 0):
        return row["enabled"] == 1
    now = _now_text()
    connection.execute(
        "UPDATE correlation_rules SET enabled=?, updated_at=? WHERE tenant_id=? AND rule_id=?",
        (1 if enabled else 0, now, tenant_id, rule_id),
    )
    _audit(
        connection, tenant_id=tenant_id,
        action="correlation.rule.enabled" if enabled else "correlation.rule.disabled",
        resource_type="correlation_rule", resource_id=rule_id,
        actor_type="user", actor_id=actor_id,
        reason=f"enabled={enabled}",
    )
    return enabled


def enable_rule(connection, *, tenant_id, rule_id, actor_id):
    return _set_rule_enabled(connection, tenant_id, rule_id, True, actor_id)


def disable_rule(connection, *, tenant_id, rule_id, actor_id):
    return _set_rule_enabled(connection, tenant_id, rule_id, False, actor_id)


def list_rules(*, tenant_id, include_versions=False):
    connection = _open("Correlation rule query unavailable")
    try:
        with transaction(connection):
            rows = connection.execute(
                """SELECT r.tenant_id,r.rule_id,r.name,r.description,r.enabled,
                          r.created_at,r.updated_at,
                          v.version,v.status,v.published_at,
                          v.correlation_type,v.grouping_mode,v.severity,
                          v.created_at as version_created_at,v.created_by
                   FROM correlation_rules r
                   LEFT JOIN correlation_rule_versions v
                     ON v.tenant_id=r.tenant_id AND v.rule_id=r.rule_id
                   WHERE r.tenant_id=?
                   ORDER BY r.rule_id, v.version DESC""",
                (tenant_id,),
            ).fetchall()
            _audit(connection, tenant_id=tenant_id, action="correlation.rule.query",
                   resource_type="correlation_rule_query", reason="tenant_rule_query")
            rules = {}
            for row in rows:
                rule_id = row["rule_id"]
                if rule_id not in rules:
                    rules[rule_id] = {
                        "rule_id": rule_id, "name": row["name"], "description": row["description"],
                        "enabled": row["enabled"] == 1, "created_at": row["created_at"],
                        "updated_at": row["updated_at"], "versions": [],
                    }
                if row["version"] is not None:
                    configuration = json.loads(
                        connection.execute(
                            "SELECT configuration_json FROM correlation_rule_versions "
                            "WHERE tenant_id=? AND rule_id=? AND version=?",
                            (tenant_id, rule_id, row["version"]),
                        ).fetchone()[0]
                    )
                    version_row = dict(row)
                    version_row["created_at"] = version_row["version_created_at"]
                    rules[rule_id]["versions"].append(_version_dict(version_row, configuration))
            result = sorted(rules.values(), key=lambda item: item["rule_id"])
            if not include_versions:
                for item in result:
                    item.pop("versions", None)
            return result
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Correlation rule query unavailable") from exc
    finally:
        connection.close()


def get_rule(*, tenant_id, rule_id, version=None):
    connection = _open("Correlation rule query unavailable")
    try:
        with transaction(connection):
            rule = connection.execute(
                "SELECT * FROM correlation_rules WHERE tenant_id=? AND rule_id=?",
                (tenant_id, rule_id),
            ).fetchone()
            if rule is None:
                return None
            if version is None:
                version_row = connection.execute(
                    """SELECT * FROM correlation_rule_versions
                       WHERE tenant_id=? AND rule_id=? ORDER BY version DESC LIMIT 1""",
                    (tenant_id, rule_id),
                ).fetchone()
            else:
                version_row = connection.execute(
                    "SELECT * FROM correlation_rule_versions WHERE tenant_id=? AND rule_id=? AND version=?",
                    (tenant_id, rule_id, version),
                ).fetchone()
            if version_row is None:
                return None
            configuration = json.loads(version_row["configuration_json"])
            return {
                "rule_id": rule["rule_id"], "name": rule["name"], "description": rule["description"],
                "enabled": rule["enabled"] == 1,
                "version": _version_dict(version_row, configuration),
            }
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Correlation rule query unavailable") from exc
    finally:
        connection.close()


def list_enabled_published_versions(connection, *, tenant_id):
    """Return enabled, published rule versions eligible for correlation evaluation.

    Disabled rules and superseded/draft versions produce no new correlation
    work. Existing groups and members are never erased by disablement.
    """
    rows = connection.execute(
        """SELECT v.tenant_id,v.rule_id,v.version,v.configuration_json,v.correlation_type,
                  v.grouping_mode,v.severity
           FROM correlation_rule_versions v
           JOIN correlation_rules r ON r.tenant_id=v.tenant_id AND r.rule_id=v.rule_id
           WHERE v.tenant_id=? AND v.status='published' AND r.enabled=1
           ORDER BY v.rule_id, v.version""",
        (tenant_id,),
    ).fetchall()
    versions = []
    for row in rows:
        configuration = json.loads(row["configuration_json"])
        versions.append({
            "rule_id": row["rule_id"], "version": row["version"],
            "configuration": configuration, "correlation_type": row["correlation_type"],
            "grouping_mode": row["grouping_mode"], "severity": row["severity"],
        })
    return versions


def _group_dict(row):
    return {
        "group_id": row["group_id"], "tenant_id": row["tenant_id"],
        "rule_id": row["rule_id"], "rule_version": row["rule_version"],
        "grouping_mode": row["grouping_mode"], "grouping_key": row["grouping_key"],
        "time_window_identity": row["time_window_identity"],
        "window_start": _window_text(row["window_start"]) if isinstance(row["window_start"], int) else row["window_start"],
        "window_end": _window_text(row["window_end"]) if isinstance(row["window_end"], int) else row["window_end"],
        "member_count": row["member_count"], "status": row["status"],
        "created_at": row["created_at"], "updated_at": row["updated_at"],
        "closed_at": row["closed_at"],
    }


def ensure_group(connection, *, tenant_id, rule_id, rule_version, grouping_mode,
                 grouping_key, time_window_identity, window_start, window_end):
    """Idempotently create or return the deterministic group for a canonical identity.

    Returns (group_id, created). Group identity is stable across membership
    changes; adding an event never changes the identity of an existing group.
    """
    base_gid = engine.group_id(
        tenant_id, rule_id, rule_version, grouping_mode, grouping_key, time_window_identity,
    )
    now = _now_text()
    if isinstance(window_start, str):
        window_start = int(datetime.fromisoformat(window_start.replace("Z", "+00:00")).timestamp())
    if isinstance(window_end, str):
        window_end = int(datetime.fromisoformat(window_end.replace("Z", "+00:00")).timestamp())
    digest = engine.canonical_identity(
        tenant_id, rule_id, rule_version, grouping_mode, grouping_key, time_window_identity,
    )
    for nonce in range(1001):
        gid = base_gid if nonce == 0 else "cgr_" + hashlib.sha256(
            (digest + "\x00" + str(nonce)).encode("utf-8")).hexdigest()
        inserted = connection.execute(
            """INSERT INTO correlation_groups
               (tenant_id,group_id,rule_id,rule_version,grouping_mode,grouping_key,
                time_window_identity,window_start,window_end,member_count,status,
                created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,0,'open',?,?) ON CONFLICT DO NOTHING""",
            (tenant_id, gid, rule_id, rule_version, grouping_mode, grouping_key,
             time_window_identity, window_start, window_end, now, now),
        )
        if inserted.rowcount == 0:
            existing = connection.execute(
                """SELECT group_id FROM correlation_groups
                   WHERE tenant_id=? AND rule_id=? AND rule_version=?
                     AND grouping_mode=? AND grouping_key=? AND time_window_identity=?""",
                (tenant_id, rule_id, rule_version, grouping_mode, grouping_key,
                 time_window_identity),
            ).fetchone()
            if existing is not None:
                return existing["group_id"], False
            continue
        connection.execute(
            """INSERT INTO correlation_group_transitions
               (tenant_id,transition_id,group_id,from_status,to_status,actor_type,actor_id,
                reason,occurred_at)
               VALUES(?,?,?,NULL,'open','system',?,'group created',?)""",
            (tenant_id, "cgt_" + uuid.uuid4().hex, gid, _ACTOR, now),
        )
        _audit(
            connection, tenant_id=tenant_id, action="correlation.group.created",
            resource_type="correlation_group", resource_id=gid,
            reason=f"rule={rule_id} version={rule_version} window={time_window_identity}",
            audit_id=deterministic_audit_id("correlation-group-created", tenant_id, gid),
        )
        return gid, True
    raise EventServiceError(409, "Unable to allocate a correlation group identity")


def add_member(connection, *, tenant_id, group_id, event_id, ingested_at):
    """Idempotently add an event while the group is open."""
    now = _now_text()
    group_lock = " FOR UPDATE OF g" if getattr(connection, "dialect", None) == "postgresql" else ""
    cursor = connection.execute(
        """INSERT INTO correlation_group_members
           (tenant_id,group_id,event_id,ingested_at,correlated_at)
           SELECT g.tenant_id,g.group_id,?,?,? FROM correlation_groups g
           WHERE g.tenant_id=? AND g.group_id=? AND g.status='open'""" + group_lock +
        " ON CONFLICT(tenant_id,group_id,event_id) DO NOTHING",
        (event_id, ingested_at, now, tenant_id, group_id),
    )
    if cursor.rowcount == 1:
        connection.execute(
            """UPDATE correlation_groups SET member_count=member_count+1,updated_at=?
               WHERE tenant_id=? AND group_id=? AND status='open'""",
            (now, tenant_id, group_id),
        )
        connection.execute(
            """INSERT INTO correlation_group_transitions
               (tenant_id,transition_id,group_id,from_status,to_status,actor_type,actor_id,
                reason,occurred_at)
               VALUES(?,?,?,'open','open','system',?,'event added to group',?)""",
            (tenant_id, "cgt_" + uuid.uuid4().hex, group_id, _ACTOR, now),
        )
        _audit(
            connection, tenant_id=tenant_id, action="correlation.event.added",
            resource_type="correlation_group", resource_id=group_id,
            reason=f"event_id={event_id}",
            audit_id=deterministic_audit_id("correlation-event-added", tenant_id, group_id, event_id),
        )
        return True
    return False


def close_group(connection, *, tenant_id, group_id, actor_id, reason):
    row = connection.execute(
        "SELECT status FROM correlation_groups WHERE tenant_id=? AND group_id=?",
        (tenant_id, group_id),
    ).fetchone()
    if row is None:
        raise EventServiceError(404, "Correlation group not found")
    if row["status"] != "open":
        raise EventServiceError(409, f"Group is {row['status']}; only open groups can be closed")
    now = _now_text()
    updated = connection.execute(
        """UPDATE correlation_groups SET status='closed',closed_at=?,updated_at=?
           WHERE tenant_id=? AND group_id=? AND status='open'""",
        (now, now, tenant_id, group_id),
    )
    if updated.rowcount != 1:
        raise EventServiceError(409, "Only open groups can be closed")
    connection.execute(
        """INSERT INTO correlation_group_transitions
           (tenant_id,transition_id,group_id,from_status,to_status,actor_type,actor_id,
            reason,occurred_at)
           VALUES(?,?,?,'open','closed','user',?,?,?)""",
        (tenant_id, "cgt_" + uuid.uuid4().hex, group_id, actor_id, reason.strip(), now),
    )
    _audit(
        connection, tenant_id=tenant_id, action="correlation.group.closed",
        resource_type="correlation_group", resource_id=group_id,
        actor_type="user", actor_id=actor_id, reason=reason.strip(),
    )


def list_groups(*, tenant_id, rule_id=None, status=None, limit=50, offset=0,
                actor_id, request_id, source_ip):
    connection = _open("Correlation group query unavailable")
    try:
        with transaction(connection):
            clauses = ["tenant_id=?"]
            values = [tenant_id]
            if rule_id is not None:
                clauses.append("rule_id=?")
                values.append(rule_id)
            if status is not None:
                clauses.append("status=?")
                values.append(status)
            rows = connection.execute(
                "SELECT * FROM correlation_groups WHERE " + " AND ".join(clauses)
                + " ORDER BY created_at DESC, group_id DESC LIMIT ? OFFSET ?",
                (*values, limit, offset),
            ).fetchall()
            _audit(connection, tenant_id=tenant_id, action="correlation.group.query",
                   resource_type="correlation_group_query",
                   actor_type="user", actor_id=actor_id, request_id=request_id,
                   source_ip=source_ip, reason="tenant_group_query")
        return [_group_dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Correlation group query unavailable") from exc
    finally:
        connection.close()


def get_group(*, tenant_id, group_id, actor_id, request_id, source_ip):
    connection = _open("Correlation group query unavailable")
    try:
        with transaction(connection):
            row = connection.execute(
                "SELECT * FROM correlation_groups WHERE tenant_id=? AND group_id=?",
                (tenant_id, group_id),
            ).fetchone()
            _audit(connection, tenant_id=tenant_id,
                   action="correlation.group.read" if row else "correlation.group.read.not_found",
                   resource_type="correlation_group", resource_id=group_id,
                   actor_type="user", actor_id=actor_id, request_id=request_id,
                   source_ip=source_ip, outcome="success" if row else "denied",
                   reason="tenant_group_read" if row else "group_not_found_in_tenant")
        return _group_dict(row) if row else None
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Correlation group query unavailable") from exc
    finally:
        connection.close()


def list_members(*, tenant_id, group_id, limit=50, offset=0,
                 actor_id, request_id, source_ip):
    connection = _open("Correlation member query unavailable")
    try:
        with transaction(connection):
            exists = connection.execute(
                "SELECT 1 FROM correlation_groups WHERE tenant_id=? AND group_id=?",
                (tenant_id, group_id),
            ).fetchone()
            if exists is None:
                raise EventServiceError(404, "Correlation group not found")
            rows = connection.execute(
                """SELECT event_id,ingested_at,correlated_at
                   FROM correlation_group_members
                   WHERE tenant_id=? AND group_id=?
                   ORDER BY correlated_at, event_id LIMIT ? OFFSET ?""",
                (tenant_id, group_id, limit, offset),
            ).fetchall()
            _audit(connection, tenant_id=tenant_id, action="correlation.member.query",
                   resource_type="correlation_group", resource_id=group_id,
                   actor_type="user", actor_id=actor_id, request_id=request_id,
                   source_ip=source_ip, reason="tenant_member_query")
        return [{"event_id": row["event_id"], "ingested_at": row["ingested_at"],
                 "correlated_at": row["correlated_at"]} for row in rows]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Correlation member query unavailable") from exc
    finally:
        connection.close()


def _grouping_key_for(configuration, context, event_id=None):
    grouping = configuration["grouping"]
    mode = grouping["mode"]
    if mode == "none":
        return ""
    key_source = grouping["key_source"]
    value = engine.resolve_field(context, key_source)
    if value is None and mode in ("entity", "pattern") and event_id is not None:
        # Missing entity identifier: use the event id as the grouping key so
        # unrelated events with missing entities do not silently merge into
        # one entity-based group.
        return f"__missing__{event_id}"
    return engine.normalize_grouping_key(value)


def correlate_event(connection, *, event, ingestion_id, raw_payload_ref, request_id, source_ip):
    """Evaluate enabled published correlation rules for one persisted event.

    Creates or updates correlation groups and membership idempotently. Never
    blocks ingestion when called from the outbox worker; failures are audited
    and the event is still accepted upstream.
    """
    if not isinstance(event, CanonicalSecurityEvent):
        raise TypeError("correlation requires a CanonicalSecurityEvent")
    tenant_id = event.tenant_id
    evidence_lock = " FOR KEY SHARE OF r" if getattr(connection, "dialect", None) == "postgresql" else ""
    event_row = connection.execute(
        """SELECT e.event_id,e.event_time,e.observed_at,e.ingested_at,e.payload_json,
                  e.source_id,e.source_instance_id,e.source_product,e.source_product_version,
                  e.connector_id,e.workload_id,e.source_event_id,e.idempotency_key
           FROM security_events e JOIN raw_event_payloads r
             ON r.tenant_id=e.tenant_id AND r.evidence_id=e.raw_payload_ref
           WHERE e.tenant_id=? AND e.event_id=? AND e.record_kind='normalized'""" + evidence_lock,
        (tenant_id, event.event_id),
    ).fetchone()
    if event_row is None:
        raise ValueError("canonical event reference is unavailable in this tenant")
    payload = json.loads(event_row["payload_json"])
    event_dict = {
        "event_id": event_row["event_id"], "event_time": event_row["event_time"],
        "observed_at": event_row["observed_at"], "ingested_at": event_row["ingested_at"],
        "category": payload.get("category"), "source_event_id": event_row["source_event_id"],
        "idempotency_key": event_row["idempotency_key"],
        "payload": payload,
    }
    source = {
        "workload_id": event_row["workload_id"], "source_id": event_row["source_id"],
        "source_instance_id": event_row["source_instance_id"],
        "product": event_row["source_product"], "connector_id": event_row["connector_id"],
    }
    context = engine.event_context(event_dict, source)
    matched_rule_ids = []
    groups_created = 0
    members_added = 0
    errors = []
    for version in list_enabled_published_versions(connection, tenant_id=tenant_id):
        configuration = version["configuration"]
        try:
            matched, matched_clauses = engine.evaluate(configuration["condition"], context)
        except engine.CorrelationEngineError as exc:
            _audit(connection, tenant_id=tenant_id, action="correlation.error",
                   resource_type="correlation_rule", resource_id=version["rule_id"],
                   request_id=request_id, source_ip=source_ip, outcome="failure",
                   reason=f"evaluation_failed_{type(exc).__name__}",
                   audit_id=deterministic_audit_id(
                       "correlation-rule-error", tenant_id, event.event_id,
                       version["rule_id"], version["version"],
                   ))
            errors.append(version["rule_id"])
            continue
        if not matched:
            continue
        matched_rule_ids.append(version["rule_id"])
        window_size = configuration["time_window"]["window_size_seconds"]
        basis = event_dict["event_time"] if event_dict["event_time"] is not None else event_dict["ingested_at"]
        basis_dt = datetime.fromisoformat(basis.replace("Z", "+00:00")) if isinstance(basis, str) else basis
        window_start, window_end, time_window_identity = engine.tumbling_window(
            int(basis_dt.timestamp()), window_size,
        )
        grouping_key = _grouping_key_for(configuration, context, event.event_id)
        group_id, created = ensure_group(
            connection, tenant_id=tenant_id, rule_id=version["rule_id"],
            rule_version=version["version"], grouping_mode=configuration["grouping"]["mode"],
            grouping_key=grouping_key, time_window_identity=time_window_identity,
            window_start=window_start, window_end=window_end,
        )
        if created:
            groups_created += 1
        if add_member(connection, tenant_id=tenant_id, group_id=group_id,
                      event_id=event.event_id, ingested_at=event_dict["ingested_at"]):
            members_added += 1
    _audit(
        connection, tenant_id=tenant_id, action="correlation.evaluated",
        resource_type="security_event", resource_id=event.event_id,
        request_id=request_id, source_ip=source_ip,
        reason="matched=" + (",".join(matched_rule_ids) if matched_rule_ids else "none")
               + "; groups_created=" + str(groups_created)
               + "; members_added=" + str(members_added)
               + ("; errors=" + ",".join(errors) if errors else ""),
        audit_id=deterministic_audit_id(
            "correlation-evaluated", tenant_id, event.event_id, engine.ENGINE_VERSION,
        ),
    )
    return {
        "engine": engine.ENGINE_VERSION,
        "matched_rule_ids": matched_rule_ids,
        "groups_created": groups_created,
        "members_added": members_added,
        "errors": errors,
        "correlation_status": "processed" if not errors else "skipped_on_error",
    }


def _window_text(epoch_seconds):
    return datetime.fromtimestamp(epoch_seconds, tz=UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
