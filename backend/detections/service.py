"""Deterministic detection processing and tenant-scoped alert lifecycle.

Processing contract: detection runs only for events that were already
authenticated, validated and persisted in the same database transaction as
their raw/normalized records. A savepoint isolates detection so an unexpected
engine error can never break event ingestion; the failure is audited and the
event is still accepted. Alerts are deduplicated per (tenant, rule, event) at
the database layer, and every lifecycle change is audited and append-only.
"""
import hashlib
import json
import sqlite3
import uuid
from datetime import timedelta

from backend.database.connection import get_connection, transaction
from backend.detections.engine import ENGINE_VERSION, RuleEvaluationError, evaluate
from backend.detections import sequence
from backend.detections.behavior import BEHAVIOR_RULES, evaluate_behavior
from backend.detections.intel import THREAT_INTEL_MATCH, evaluate_intel
from backend.detections import tuning as tuning_service
from backend.detections.rules import enabled_rules
from backend.events.audit import append_event_audit, deterministic_audit_id
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError
from backend.findings import service as finding_service

ALLOWED_TRANSITIONS = {("new", "acknowledged"), ("acknowledged", "resolved"), ("resolved", "new")}
_STATUSES = ("new", "acknowledged", "resolved")
_ACTOR = "detection-engine/1"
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


def _event_context(*, normalized_payload, source_event_id, event_time, time_quality,
                   source_id, source_instance_id, source_product, source_product_version,
                   connector_id, workload_id):
    return {
        "event": {
            "source_event_id": source_event_id,
            "event_time": event_time,
            "time_quality": time_quality,
            "source_id": source_id,
            "source_instance_id": source_instance_id,
            "source_product": source_product,
            "source_product_version": source_product_version,
            "connector_id": connector_id,
            "workload_id": workload_id,
        },
        "payload": normalized_payload,
    }


def _rule_fired(connection, *, tenant_id, rule, matched_clauses, context, event_fields,
                request_id, source_ip, suppression=None):
    """Insert one alert for a fired rule; returns True when a new row was created.

    The (tenant_id, rule_id, event_id) uniqueness constraint is the duplicate
    guard: reprocessing the same event and rule can never create a second alert.
    """
    detected_at = utc_text(utc_now())
    alert_id = "alr_" + uuid.uuid4().hex
    finding = finding_service.create_detection_finding(
        connection, tenant_id=tenant_id, event_id=event_fields["event_id"],
        evidence_id=event_fields["raw_payload_ref"], rule=rule,
        matched_clauses=matched_clauses, detected_at=detected_at,
    )
    if suppression is not None:
        key, window_seconds = suppression
        since = utc_text(utc_now() - timedelta(seconds=window_seconds))
        open_alert = connection.execute(
            """SELECT alert_id FROM detection_alerts
               WHERE tenant_id=? AND rule_id=? AND suppression_key=? AND status<>'resolved'
                 AND detected_at>=? ORDER BY detected_at DESC, alert_id LIMIT 1""",
            (tenant_id, rule.rule_id, key, since),
        ).fetchone()
        if open_alert is not None:
            # Same rule, same key, inside the window: record the hit on the open alert.
            finding_service.link_finding_to_alert(
                connection, tenant_id=tenant_id, alert_id=open_alert["alert_id"],
                finding_id=finding["finding_id"], linked_at=detected_at,
            )
            _audit(connection, tenant_id=tenant_id, action="detection.alert.suppressed",
                   resource_type="detection_alert", resource_id=open_alert["alert_id"],
                   request_id=request_id, source_ip=source_ip,
                   reason=f"rule={rule.rule_id} repeat joined the open alert",
                   audit_id=deterministic_audit_id("detection-alert-suppressed", tenant_id,
                                                   rule.rule_id, event_fields["event_id"]))
            return False, finding["finding_id"]
    rationale = {
        "engine": ENGINE_VERSION,
        "rule_id": rule.rule_id,
        "rule_version": rule.version,
        "title": rule.title,
        "rule_description": rule.description,
        "detection_rationale": rule.rationale,
        "alert_severity": rule.alert_severity,
        "matched_conditions": matched_clauses,
        "evaluated_at": detected_at,
        # machine / user / source IP: lets alert-level sequences join stories across collectors
        "entities": sequence.entities(context.get("payload"), context.get("event")),
    }
    evidence = {
        "event_id": event_fields["event_id"],
        "ingestion_id": event_fields["ingestion_id"],
        "source_event_id": context["event"]["source_event_id"],
        "raw_payload_ref": event_fields["raw_payload_ref"],
        "event_time": context["event"]["event_time"],
        "time_quality": context["event"]["time_quality"],
        "observed_at": event_fields["observed_at"],
        "ingested_at": event_fields["ingested_at"],
        "source": {
            "source_id": context["event"]["source_id"],
            "source_instance_id": context["event"]["source_instance_id"],
            "product": context["event"]["source_product"],
            "product_version": context["event"]["source_product_version"],
            "connector_id": context["event"]["connector_id"],
            "workload_id": context["event"]["workload_id"],
        },
    }
    cursor = connection.execute(
        """INSERT OR IGNORE INTO detection_alerts
           (tenant_id,alert_id,rule_id,rule_version,event_id,ingestion_id,source_event_id,
            severity,status,detected_at,acknowledged_at,resolved_at,rationale_json,evidence_json,
            suppression_key)
           VALUES(?,?,?,?,?,?,?,?, 'new', ?, NULL, NULL, ?, ?, ?)""",
        (tenant_id, alert_id, rule.rule_id, rule.version, event_fields["event_id"],
         event_fields["ingestion_id"], context["event"]["source_event_id"],
         rule.alert_severity, detected_at,
         json.dumps(rationale, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
         json.dumps(evidence, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
         suppression[0] if suppression is not None else None,
        ),
    )
    created = cursor.rowcount == 1
    alert = connection.execute(
        """SELECT alert_id FROM detection_alerts
           WHERE tenant_id=? AND rule_id=? AND event_id=?""",
        (tenant_id, rule.rule_id, event_fields["event_id"]),
    ).fetchone()
    if alert is None:
        raise sqlite3.IntegrityError("detection alert insert did not produce a tenant-scoped alert")
    alert_id = alert["alert_id"]
    finding_service.link_finding_to_alert(
        connection, tenant_id=tenant_id, alert_id=alert_id,
        finding_id=finding["finding_id"], linked_at=detected_at,
    )
    if created:
        connection.execute(
            """INSERT INTO detection_alert_transitions
               (tenant_id,alert_id,transition_id,from_status,to_status,actor_type,actor_id,
                reason,occurred_at)
               VALUES(?,?,?,NULL,'new','system',?,'alert opened by detection engine',?)""",
            (tenant_id, alert_id, "trn_" + uuid.uuid4().hex, _ACTOR, detected_at),
        )
        _audit(
            connection, tenant_id=tenant_id, action="detection.alert.created",
            resource_type="detection_alert", resource_id=alert_id,
            request_id=request_id, source_ip=source_ip,
            reason=f"rule={rule.rule_id} version={rule.version} matched",
            audit_id=deterministic_audit_id("detection-alert-created", tenant_id,
                                            rule.rule_id, rule.version,
                                            event_fields["event_id"]),
        )
    return created, finding["finding_id"]


def process_detection_for_event(connection, *, tenant_id, event_id, ingestion_id,
                                raw_payload_ref, normalized_payload, source_event_id,
                                event_time, time_quality, observed_at, ingested_at,
                                source_id, source_instance_id, source_product,
                                source_product_version, connector_id, workload_id,
                                request_id, source_ip):
    """Evaluate all enabled rules for one accepted event inside a savepoint.

    Returns a bounded summary for the ingestion response. Any unexpected
    failure rolls back only the detection work, keeps the event accepted, and
    is recorded as a detection.error audit row.
    """
    context = _event_context(
        normalized_payload=normalized_payload, source_event_id=source_event_id,
        event_time=event_time, time_quality=time_quality, source_id=source_id,
        source_instance_id=source_instance_id, source_product=source_product,
        source_product_version=source_product_version, connector_id=connector_id,
        workload_id=workload_id,
    )
    event_fields = {
        "event_id": event_id, "ingestion_id": ingestion_id,
        "raw_payload_ref": raw_payload_ref, "observed_at": observed_at,
        "ingested_at": ingested_at,
    }
    connection.execute("SAVEPOINT detection_processing")
    try:
        matched_rule_ids, created_rule_ids, finding_ids = [], [], []
        excepted_rule_ids, suppressed_rule_ids = [], []
        # Own savepoint: unreadable tuning (e.g. schema not migrated yet) falls back to the
        # platform defaults and is audited; it never stops detection.
        connection.execute("SAVEPOINT detection_tuning")
        try:
            tuning = tuning_service.load(connection, tenant_id, ingested_at)
            connection.execute("RELEASE detection_tuning")
        except Exception as exc:  # noqa: BLE001 - isolated, audited, never fatal
            connection.execute("ROLLBACK TO detection_tuning")
            connection.execute("RELEASE detection_tuning")
            tuning = tuning_service.Tuning({}, ())
            _audit(connection, tenant_id=tenant_id, action="detection.error",
                   resource_type="detection_tuning", resource_id=tenant_id,
                   request_id=request_id, source_ip=source_ip, outcome="failure",
                   reason=f"tuning_unavailable_{type(exc).__name__}",
                   audit_id=deterministic_audit_id("detection-tuning-error", tenant_id, event_id))

        def fire(rule, clauses):
            """Single path for every rule: exception -> suppression -> alert."""
            exception_id = tuning.exception_for(rule.rule_id, normalized_payload)
            if exception_id is not None:
                excepted_rule_ids.append(rule.rule_id)
                _audit(connection, tenant_id=tenant_id, action="detection.excepted",
                       resource_type="detection_rule", resource_id=rule.rule_id,
                       request_id=request_id, source_ip=source_ip,
                       reason=f"exception={exception_id} event={event_id}",
                       audit_id=deterministic_audit_id("detection-excepted", tenant_id, event_id,
                                                       rule.rule_id, exception_id))
                return
            matched_rule_ids.append(rule.rule_id)
            setting = tuning.setting(rule.rule_id)
            key = tuning.suppression_key(rule.rule_id, normalized_payload)
            alert_created, finding_id = _rule_fired(
                connection, tenant_id=tenant_id, rule=tuning.apply(rule),
                matched_clauses=clauses, context=context, event_fields=event_fields,
                request_id=request_id, source_ip=source_ip,
                suppression=(key, setting.suppress_window_seconds) if key else None,
            )
            finding_ids.append(finding_id)
            if alert_created:
                created_rule_ids.append(rule.rule_id)
            elif key:
                suppressed_rule_ids.append(rule.rule_id)
        rule_signature = hashlib.sha256(json.dumps(
            [(rule.rule_id, rule.version) for rule in enabled_rules()]
            + [(rule.rule_id, rule.version) for rule, _spec in BEHAVIOR_RULES if rule.enabled]
            + ([(THREAT_INTEL_MATCH.rule_id, THREAT_INTEL_MATCH.version)]
               if THREAT_INTEL_MATCH.enabled else [])
            + [(rule.rule_id, rule.version) for rule in sequence.SEQUENCE_RULES if rule.enabled],
            separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        for rule in enabled_rules():
            if not tuning.setting(rule.rule_id).enabled:
                continue
            try:
                matched, matched_clauses = evaluate(rule, context)
            except RuleEvaluationError as exc:
                _audit(connection, tenant_id=tenant_id, action="detection.error",
                       resource_type="detection_rule", resource_id=rule.rule_id,
                       request_id=request_id, source_ip=source_ip, outcome="failure",
                           reason=f"evaluation_failed_{type(exc).__name__}",
                           audit_id=deterministic_audit_id(
                               "detection-rule-error", tenant_id, event_id,
                               rule.rule_id, rule.version,
                           ))
                continue
            if not matched:
                continue
            fire(rule, matched_clauses)
        for rule, spec in BEHAVIOR_RULES:
            if not rule.enabled or not tuning.setting(rule.rule_id).enabled:
                continue
            spec = tuning.apply_spec(rule.rule_id, spec)
            try:
                triggered, trigger_clauses = evaluate(rule, context)
                if not triggered:
                    continue
                matched, behavior_clauses = evaluate_behavior(
                    connection, tenant_id=tenant_id, spec=spec, context=context,
                    event_id=event_id, ingested_at=ingested_at,
                )
            except (RuleEvaluationError, ValueError, KeyError, TypeError) as exc:
                _audit(connection, tenant_id=tenant_id, action="detection.error",
                       resource_type="detection_rule", resource_id=rule.rule_id,
                       request_id=request_id, source_ip=source_ip, outcome="failure",
                       reason=f"behavior_evaluation_failed_{type(exc).__name__}",
                       audit_id=deterministic_audit_id(
                           "detection-rule-error", tenant_id, event_id,
                           rule.rule_id, rule.version,
                       ))
                continue
            if not matched:
                continue
            fire(rule, trigger_clauses + behavior_clauses)
        story_rule = sequence.GUESSED_LOGIN_THEN_ACTIVITY
        follow_ups = sequence.FOLLOW_UP_RULES.intersection(matched_rule_ids)
        if follow_ups and story_rule.enabled and tuning.setting(story_rule.rule_id).enabled:
            # Own savepoint: a failed lookup must never undo the alerts already raised for this event.
            connection.execute("SAVEPOINT detection_sequence")
            try:
                found = sequence.entities(normalized_payload, context["event"])
                initial = sequence.find_initial(connection, tenant_id, found)
                connection.execute("RELEASE detection_sequence")
            except Exception as exc:  # noqa: BLE001 - isolated, audited, never fatal
                connection.execute("ROLLBACK TO detection_sequence")
                connection.execute("RELEASE detection_sequence")
                initial = None
                _audit(connection, tenant_id=tenant_id, action="detection.error",
                       resource_type="detection_rule", resource_id=story_rule.rule_id,
                       request_id=request_id, source_ip=source_ip, outcome="failure",
                       reason=f"sequence_evaluation_failed_{type(exc).__name__}",
                       audit_id=deterministic_audit_id("detection-rule-error", tenant_id, event_id,
                                                       story_rule.rule_id, story_rule.version))
            if initial is not None:
                fire(story_rule, sequence.story_clauses(initial, follow_ups, found))
        if THREAT_INTEL_MATCH.enabled and tuning.setting(THREAT_INTEL_MATCH.rule_id).enabled:
            rule = THREAT_INTEL_MATCH
            # Own savepoint: a failed lookup (e.g. schema not yet migrated) must
            # never undo the other rules' results for this event.
            connection.execute("SAVEPOINT detection_intel")
            try:
                matched, intel_clauses = evaluate_intel(
                    connection, tenant_id=tenant_id, payload=normalized_payload,
                    now_text=ingested_at,
                )
                connection.execute("RELEASE detection_intel")
            except Exception as exc:  # noqa: BLE001 - isolated, audited, never fatal
                connection.execute("ROLLBACK TO detection_intel")
                connection.execute("RELEASE detection_intel")
                matched, intel_clauses = False, []
                _audit(connection, tenant_id=tenant_id, action="detection.error",
                       resource_type="detection_rule", resource_id=rule.rule_id,
                       request_id=request_id, source_ip=source_ip, outcome="failure",
                       reason=f"intel_evaluation_failed_{type(exc).__name__}",
                       audit_id=deterministic_audit_id(
                           "detection-rule-error", tenant_id, event_id,
                           rule.rule_id, rule.version,
                       ))
            if matched:
                fire(rule, intel_clauses)
        _audit(connection, tenant_id=tenant_id, action="detection.evaluated",
               resource_type="security_event", resource_id=event_id,
               request_id=request_id, source_ip=source_ip,
               reason="matched=" + (",".join(matched_rule_ids) if matched_rule_ids else "none"),
               audit_id=deterministic_audit_id(
                   "detection-evaluated", tenant_id, event_id, ENGINE_VERSION,
                   rule_signature,
               ))
        connection.execute("RELEASE detection_processing")
    except Exception:
        connection.execute("ROLLBACK TO detection_processing")
        connection.execute("RELEASE detection_processing")
        _audit(connection, tenant_id=tenant_id, action="detection.error",
               resource_type="security_event", resource_id=event_id,
               request_id=request_id, source_ip=source_ip, outcome="failure",
               reason="detection_processing_failed",
               audit_id=deterministic_audit_id(
                   "detection-processing-error", tenant_id, event_id, ENGINE_VERSION,
               ))
        return {"engine": ENGINE_VERSION, "matched_rule_ids": [],
                "alerts_created": 0, "detection_status": "skipped_on_error"}
    summary = {
        "engine": ENGINE_VERSION,
        "matched_rule_ids": matched_rule_ids,
        "alerts_created": len(created_rule_ids),
        "finding_ids": finding_ids,
        "detection_status": "processed",
    }
    # Only present when tuning acted, so the collector response is unchanged otherwise.
    if excepted_rule_ids:
        summary["excepted_rule_ids"] = excepted_rule_ids
    if suppressed_rule_ids:
        summary["suppressed_rule_ids"] = suppressed_rule_ids
    return summary


def process_detection_for_canonical_event(connection, *, event, ingestion_id,
                                          raw_payload_ref, request_id, source_ip):
    """Detection entry point consuming the versioned internal event contract."""
    if not isinstance(event, CanonicalSecurityEvent):
        raise TypeError("detection requires a CanonicalSecurityEvent")
    source = event.source
    return process_detection_for_event(
        connection, tenant_id=event.tenant_id, event_id=event.event_id,
        ingestion_id=ingestion_id, raw_payload_ref=raw_payload_ref,
        normalized_payload=event.canonical_payload,
        source_event_id=event.source_event_id,
        event_time=utc_text(event.event_time) if event.event_time else None,
        time_quality=event.time_quality.status,
        observed_at=utc_text(event.observed_at), ingested_at=utc_text(event.ingested_at),
        source_id=source.source_id, source_instance_id=source.source_instance_id,
        source_product=source.product, source_product_version=source.product_version,
        connector_id=source.connector_id, workload_id=source.workload_id,
        request_id=request_id, source_ip=source_ip,
    )


def _alert_dict(row, finding_refs):
    return {
        "alert_id": row["alert_id"],
        "tenant_id": row["tenant_id"],
        "rule": {"rule_id": row["rule_id"], "version": row["rule_version"]},
        "severity": row["severity"],
        "status": row["status"],
        "detected_at": row["detected_at"],
        "acknowledged_at": row["acknowledged_at"],
        "resolved_at": row["resolved_at"],
        "rationale": json.loads(row["rationale_json"]),
        "evidence": json.loads(row["evidence_json"]),
        "finding_refs": finding_refs,
    }


def _alerts_with_findings(connection, tenant_id, rows):
    if not rows:
        return []
    alert_ids = [row["alert_id"] for row in rows]
    placeholders = ",".join("?" for _ in alert_ids)
    refs_by_alert = {alert_id: [] for alert_id in alert_ids}
    for item in connection.execute(
        "SELECT alert_id,finding_id,relation_role FROM detection_alert_findings "
        f"WHERE tenant_id=? AND alert_id IN ({placeholders}) ORDER BY alert_id,finding_id",
        (tenant_id, *alert_ids),
    ).fetchall():
        refs_by_alert[item["alert_id"]].append({
            "finding_id": item["finding_id"], "relation_role": item["relation_role"],
        })
    return [_alert_dict(row, refs_by_alert[row["alert_id"]]) for row in rows]


def list_alerts(*, tenant_id, status=None, severity=None, rule_id=None,
                limit=50, offset=0, actor_id, request_id, source_ip):
    clauses, values = ["tenant_id=?"], [tenant_id]
    column_for = {"status": "status", "severity": "severity", "rule_id": "rule_id"}
    for name, value in (("status", status), ("severity", severity), ("rule_id", rule_id)):
        if value is not None:
            if not isinstance(value, str) or not value or len(value) > _MAX_FILTER_LENGTH:
                raise EventServiceError(422, f"{name} filter is invalid")
            clauses.append(f"{column_for[name]}=?")
            values.append(value)
    connection = _open("Alert query unavailable")
    try:
        with transaction(connection):
            rows = connection.execute(
                "SELECT * FROM detection_alerts WHERE " + " AND ".join(clauses)
                + " ORDER BY detected_at DESC, alert_id DESC LIMIT ? OFFSET ?",
                (*values, limit, offset),
            ).fetchall()
            _audit(connection, tenant_id=tenant_id, action="alert.query",
                   resource_type="detection_alert_query", actor_type="user",
                   actor_id=actor_id, request_id=request_id, source_ip=source_ip,
                   reason="tenant_alert_query")
            return _alerts_with_findings(connection, tenant_id, rows)
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Alert query unavailable") from exc
    finally:
        connection.close()


def get_alert(*, tenant_id, alert_id, actor_id, request_id, source_ip):
    connection = _open("Alert query unavailable")
    try:
        with transaction(connection):
            row = connection.execute(
                "SELECT * FROM detection_alerts WHERE tenant_id=? AND alert_id=?",
                (tenant_id, alert_id),
            ).fetchone()
            _audit(connection, tenant_id=tenant_id,
                   action="alert.read" if row else "alert.read.not_found",
                   resource_type="detection_alert", resource_id=alert_id,
                   actor_type="user", actor_id=actor_id, request_id=request_id,
                   source_ip=source_ip, outcome="success" if row else "denied",
                   reason="tenant_alert_read" if row else "alert_not_found_in_tenant")
            return _alerts_with_findings(connection, tenant_id, [row])[0] if row else None
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Alert query unavailable") from exc
    finally:
        connection.close()


def add_supporting_finding(*, principal, alert_id, finding_id, reason,
                           request_id, source_ip):
    if not {"alerts:manage", "findings:read"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    tenant_id = principal.tenant_id
    connection = _open("Alert link unavailable")
    try:
        with transaction(connection):
            pair = connection.execute(
                """SELECT 1 FROM detection_alerts a JOIN findings f ON f.tenant_id=a.tenant_id
                   WHERE a.tenant_id=? AND a.alert_id=? AND f.finding_id=?""",
                (tenant_id, alert_id, finding_id),
            ).fetchone()
            if pair is not None:
                finding_service.link_finding_to_alert(
                    connection, tenant_id=tenant_id, alert_id=alert_id, finding_id=finding_id,
                    linked_at=utc_text(utc_now()), relation_role="supporting",
                    actor_type="user", actor_id=principal.user_id, request_id=request_id,
                    source_ip=source_ip, reason=f"finding_id={finding_id}; {reason}",
                )
                relation = connection.execute(
                    """SELECT finding_id,relation_role FROM detection_alert_findings
                       WHERE tenant_id=? AND alert_id=? AND finding_id=?""",
                    (tenant_id, alert_id, finding_id),
                ).fetchone()
                return dict(relation)
            _audit(connection, tenant_id=tenant_id, action="finding.alert.link.denied",
                   resource_type="detection_alert", resource_id=alert_id,
                   actor_type="user", actor_id=principal.user_id, request_id=request_id,
                   source_ip=source_ip, outcome="denied",
                   reason="alert_or_finding_not_found_in_tenant")
        raise EventServiceError(404, "Alert or finding not found")
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Alert link unavailable") from exc
    finally:
        connection.close()


def transition_alert(*, tenant_id, alert_id, to_status, actor_id, reason,
                     request_id, source_ip):
    if to_status not in _STATUSES:
        raise EventServiceError(422, "Unknown alert status")
    if to_status == "new" and not (isinstance(reason, str) and reason.strip() and len(reason) <= 500):
        raise EventServiceError(422, "A reopen reason is required")
    connection = _open("Alert update unavailable")
    failure = None
    updated = None
    try:
        with transaction(connection):
            lock = " FOR UPDATE" if getattr(connection, "dialect", None) == "postgresql" else ""
            row = connection.execute(
                "SELECT status FROM detection_alerts WHERE tenant_id=? AND alert_id=?" + lock,
                (tenant_id, alert_id),
            ).fetchone()
            if row is None:
                _audit(connection, tenant_id=tenant_id, action="alert.transition.denied",
                       resource_type="detection_alert", resource_id=alert_id,
                       actor_type="user", actor_id=actor_id, request_id=request_id,
                       source_ip=source_ip, outcome="denied",
                       reason="alert_not_found_in_tenant")
                failure = EventServiceError(404, "Alert not found")
            elif (row["status"], to_status) not in ALLOWED_TRANSITIONS:
                _audit(connection, tenant_id=tenant_id, action="alert.transition.denied",
                       resource_type="detection_alert", resource_id=alert_id,
                       actor_type="user", actor_id=actor_id, request_id=request_id,
                       source_ip=source_ip, outcome="denied",
                       reason=f"invalid_transition_{row['status']}_to_{to_status}")
                failure = EventServiceError(
                    409, f"Invalid alert transition from {row['status']} to {to_status}")
            else:
                from_status = row["status"]
                now = utc_text(utc_now())
                if to_status == "new":
                    timestamps = "acknowledged_at=NULL, resolved_at=NULL"
                    values = ()
                else:
                    timestamp_column = ("acknowledged_at" if to_status == "acknowledged"
                                        else "resolved_at")
                    timestamps = f"{timestamp_column}=?"
                    values = (now,)
                cursor = connection.execute(
                    f"UPDATE detection_alerts SET status=?, {timestamps} "
                    "WHERE tenant_id=? AND alert_id=? AND status=?",
                    (to_status, *values, tenant_id, alert_id, from_status),
                )
                if cursor.rowcount != 1:
                    failure = EventServiceError(409, "Alert state changed; retry the transition")
                    _audit(connection, tenant_id=tenant_id, action="alert.transition.denied",
                           resource_type="detection_alert", resource_id=alert_id,
                           actor_type="user", actor_id=actor_id, request_id=request_id,
                           source_ip=source_ip, outcome="denied",
                           reason="concurrent_transition_conflict")
                else:
                    failure = None
                    updated = None
                    connection.execute(
                        """INSERT INTO detection_alert_transitions
                           (tenant_id,alert_id,transition_id,from_status,to_status,actor_type,
                            actor_id,reason,request_id,source_ip,occurred_at)
                           VALUES(?,?,?,?,?,'user',?,?,?,?,?)""",
                        (tenant_id, alert_id, "trn_" + uuid.uuid4().hex, from_status, to_status,
                         actor_id, reason, request_id, source_ip, now),
                    )
                    _audit(connection, tenant_id=tenant_id,
                           action="alert.reopened" if to_status == "new" else f"alert.{to_status}",
                           resource_type="detection_alert", resource_id=alert_id,
                           actor_type="user", actor_id=actor_id, request_id=request_id,
                           source_ip=source_ip, reason=reason if to_status == "new"
                           else f"transition_{from_status}_to_{to_status}")
                    updated = connection.execute(
                        "SELECT * FROM detection_alerts WHERE tenant_id=? AND alert_id=?",
                        (tenant_id, alert_id),
                    ).fetchone()
                    updated = _alerts_with_findings(connection, tenant_id, [updated])[0]
        if failure is not None:
            raise failure
        return updated
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Alert update unavailable") from exc
    finally:
        connection.close()


def list_alert_history(*, tenant_id, alert_id, actor_id, request_id, source_ip):
    connection = _open("Alert query unavailable")
    try:
        with transaction(connection):
            exists = connection.execute(
                "SELECT 1 FROM detection_alerts WHERE tenant_id=? AND alert_id=?",
                (tenant_id, alert_id),
            ).fetchone()
            if exists is None:
                raise EventServiceError(404, "Alert not found")
            rows = connection.execute(
                """SELECT transition_id,from_status,to_status,actor_type,actor_id,reason,
                          request_id,occurred_at
                   FROM detection_alert_transitions
                   WHERE tenant_id=? AND alert_id=? ORDER BY occurred_at, transition_id""",
                (tenant_id, alert_id),
            ).fetchall()
            _audit(connection, tenant_id=tenant_id, action="alert.history.read",
                   resource_type="detection_alert", resource_id=alert_id,
                   actor_type="user", actor_id=actor_id, request_id=request_id,
                   source_ip=source_ip, reason="alert_transition_history")
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Alert query unavailable") from exc
    finally:
        connection.close()


def rule_catalog():
    """Platform rule definitions; identical for every tenant, read-only."""
    return [
        {
            "rule_id": rule.rule_id, "version": rule.version, "enabled": rule.enabled,
            "alert_severity": rule.alert_severity, "title": rule.title,
            "description": rule.description, "rationale": rule.rationale,
            "condition": rule.condition, "engine": ENGINE_VERSION,
            "mitre": list(getattr(rule, "mitre", ())), "origin": getattr(rule, "origin", "") or None,
        }
        for rule in sorted(enabled_rules() + tuple(rule for rule, _spec in BEHAVIOR_RULES if rule.enabled)
                           + ((THREAT_INTEL_MATCH,) if THREAT_INTEL_MATCH.enabled else ())
                           + tuple(rule for rule in sequence.SEQUENCE_RULES if rule.enabled),
                           key=lambda item: item.rule_id)
    ]


def detection_coverage(*, tenant_id, permissions, days, actor_id, request_id, source_ip):
    """MITRE ATT&CK coverage of the rule set, with alert counts per rule and techniques seen in IDS signatures."""
    from backend.detections.mitre import coverage
    from backend.detections.rules import all_rules
    if days not in (7, 30, 90):
        raise EventServiceError(422, "days must be 7, 30 or 90")
    since = utc_text(utc_now() - timedelta(days=days))
    connection = _open("Coverage unavailable")
    try:
        with transaction(connection):
            rule_alerts = {row["rule_id"]: row["n"] for row in connection.execute(
                """SELECT rule_id, COUNT(*) AS n FROM detection_alerts WHERE tenant_id=? AND detected_at>=?
                   GROUP BY rule_id""", (tenant_id, since)).fetchall()}
            observed = {}
            if "events:read" in permissions:  # techniques named by network signatures (per signature, not per rule)
                for row in connection.execute(
                        """SELECT payload_json FROM security_events WHERE tenant_id=? AND record_kind='normalized'
                           AND source_product='suricata' AND ingested_at>=? ORDER BY ingested_at DESC LIMIT 20000""",
                        (tenant_id, since)).fetchall():
                    try:
                        payload = json.loads(row["payload_json"] or "{}")
                    except ValueError:
                        continue
                    technique = ((payload.get("extensions") or {}).get("source_fields") or {}).get("ids.mitre_technique")
                    if payload.get("activity") == "ids_alert" and isinstance(technique, str) and technique.startswith("T"):
                        observed[technique[:16]] = observed.get(technique[:16], 0) + 1
            _audit(connection, tenant_id=tenant_id, action="detection.coverage.viewed", resource_type="detection_rule",
                   resource_id=f"mitre_last_{days}d", request_id=request_id, source_ip=source_ip,
                   actor_type="user", actor_id=actor_id)
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Coverage unavailable") from exc
    finally:
        connection.close()
    result = coverage(all_rules(), rule_alerts, observed)
    result["days"] = days
    return result
