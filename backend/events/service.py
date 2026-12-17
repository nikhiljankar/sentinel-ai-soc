import hashlib
import json
import re
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from time import perf_counter_ns
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from backend.correlation.outbox import CorrelationEventOutbox
from backend.database.connection import get_connection, transaction
from backend.database.tenant_context import bind_verified_collector
from backend.detections.service import process_detection_for_canonical_event
from backend.events.audit import append_event_audit
from backend.events.local_capacity import backlog_full
from backend.events.canonical import (
    ActionOutcome,
    CanonicalSecurityEvent,
    EventSource,
    EvidenceReference,
    ParserVersion,
    Provenance,
    Risk,
    TimeQuality,
)
from backend.events.contracts import (
    EventSubmission,
    canonical_event_time,
    normalize_source_payload,
    utc_now,
    utc_text,
    validate_json_depth,
)
from backend.events.errors import EventServiceError  # single shared error type
from backend.events.handoff import SQLiteEventOutbox

MAX_BODY_BYTES = 256 * 1024
CLOCK_SKEW_SECONDS = 300
NONCE_TTL_SECONDS = 600
NORMALIZER_VERSION = "sentinel-generic-source/1"
NATIVE_NORMALIZER_VERSION = "sentinel-generic-source/2"
EVENT_OUTBOX = SQLiteEventOutbox()
CORRELATION_OUTBOX = CorrelationEventOutbox()
_KEY_ID = re.compile(r"^wlk_[0-9a-f]{32}$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_SIGNATURE = re.compile(r"^[0-9a-f]{128}$")
_TIMESTAMP = re.compile(r"^[0-9]{10,12}$")


def _normalizer_version(source_payload):
    return NATIVE_NORMALIZER_VERSION if source_payload.native_event is not None else NORMALIZER_VERSION


def _open_connection(message):
    try:
        return get_connection()
    except sqlite3.Error as exc:
        raise EventServiceError(503, message) from exc


def _canonical_json(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_non_json_constant(value):
    raise ValueError("non-finite JSON number")


def _parse_submission(raw_body):
    try:
        document = json.loads(
            raw_body.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_json_constant,
        )
        validate_json_depth(document)
        submission = EventSubmission.model_validate(document)
        return submission, _canonical_json(document)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError, ValidationError) as exc:
        raise EventServiceError(422, "Invalid security event payload") from exc


def signing_message(*, method, path, timestamp, nonce, raw_body):
    """Return the versioned, unambiguous message signed by the workload key."""
    body_digest = hashlib.sha256(raw_body).hexdigest()
    fields = (
        "SENTINEL-EVENT-INGEST-V1", method.upper(), path, timestamp,
        nonce, body_digest,
    )
    return "\n".join(fields).encode("utf-8")


def _verify_signature(public_key, signature_hex, message):
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature_hex), message,
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _audit(connection, *, tenant_id, workload_id, action, outcome, reason,
           request_id, source_ip, resource_id=None):
    append_event_audit(
        connection, tenant_id=tenant_id, actor_type="workload",
        actor_id=workload_id, action=action,
        resource_type="security_event" if resource_id else "event_ingestion",
        resource_id=resource_id, request_id=request_id, source_ip=source_ip,
        outcome=outcome, reason=reason,
    )


def _time_quality(submission, now):
    if submission.event_time is None:
        return submission.time_quality
    parsed = datetime.fromisoformat(submission.event_time.replace("Z", "+00:00"))
    if parsed.astimezone(UTC) > now + timedelta(seconds=CLOCK_SKEW_SECONDS):
        return "skewed"
    return "source"


def ingest_signed_event(*, tenant_id, key_id, timestamp, nonce, signature,
                        method, path, raw_body, request_id, source_ip,
                        now=None):
    started_ns = perf_counter_ns()
    if len(raw_body) > MAX_BODY_BYTES:
        raise EventServiceError(413, "Security event payload exceeds the size limit")
    if (not isinstance(tenant_id, str) or not 1 <= len(tenant_id) <= 200 or "\n" in tenant_id
            or not _KEY_ID.fullmatch(key_id or "") or not _TIMESTAMP.fullmatch(timestamp or "")
            or not _NONCE.fullmatch(nonce or "") or not _SIGNATURE.fullmatch(signature or "")):
        raise EventServiceError(401, "Invalid workload credentials")

    now = now or utc_now()
    now_text = utc_text(now)
    signed_message = signing_message(
        method=method, path=path, timestamp=timestamp, nonce=nonce, raw_body=raw_body,
    )
    key_lookup_sql = """SELECT k.tenant_id,k.key_id,k.workload_id,k.public_key,k.status key_status,
                         k.not_before,k.expires_at,w.source_id,w.source_instance_id,
                         w.source_product,w.source_product_version,w.connector_id,
                         w.status workload_status
                  FROM event_workload_keys k JOIN event_workloads w
                    ON w.tenant_id=k.tenant_id AND w.workload_id=k.workload_id
                  WHERE k.tenant_id=? AND k.key_id=?"""
    lookup_connection = _open_connection("Workload credential lookup unavailable")
    try:
        postgres = getattr(lookup_connection, "dialect", None) == "postgresql"
        lookup = "SELECT * FROM sentinel_lookup_collector_key(?,?)" if postgres else key_lookup_sql
        key = lookup_connection.execute(lookup, (tenant_id, key_id)).fetchone()
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Workload credential lookup unavailable") from exc
    finally:
        lookup_connection.close()
    if key is None or not _verify_signature(key["public_key"], signature, signed_message):
        # Unauthenticated traffic does not acquire SQLite's write lock or create
        # tenant audit rows that could be spammed by a caller without a key.
        raise EventServiceError(401, "Invalid workload credentials")
    verified_public_key = key["public_key"]

    connection = _open_connection("Event persistence unavailable; retry with the same idempotency key")
    failure = None
    result = None
    try:
        with transaction(connection):
            if postgres:
                try:
                    bind_verified_collector(
                        connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                        workload_key_id=key_id, public_key=verified_public_key,
                    )
                except sqlite3.Error as exc:
                    if getattr(exc.__cause__, "sqlstate", None) == "42501":
                        raise EventServiceError(401, "Invalid workload credentials") from exc
                    raise
                except RuntimeError as exc:
                    raise EventServiceError(503, "Collector tenant authorization unavailable") from exc
            # Recheck mutable status after obtaining the transaction lock so a
            # concurrent revocation takes effect before event acceptance.
            if postgres:
                key = connection.execute(
                    "SELECT * FROM sentinel_bound_collector_metadata()"
                ).fetchone()
            else:
                key = connection.execute(
                    key_lookup_sql, (tenant_id, key_id)
                ).fetchone()
            if key is None or not secrets.compare_digest(key["public_key"], verified_public_key):
                failure = EventServiceError(401, "Invalid workload credentials")
            else:
                try:
                    signed_at = int(timestamp)
                    not_before = datetime.fromisoformat(key["not_before"].replace("Z", "+00:00"))
                    expires_at = datetime.fromisoformat(key["expires_at"].replace("Z", "+00:00"))
                except (ValueError, TypeError):
                    signed_at, not_before, expires_at = 0, now, now
                if key["key_status"] != "active" or key["workload_status"] != "active":
                    _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                           action="event.ingestion.denied", outcome="denied", reason="credential_revoked",
                           request_id=request_id, source_ip=source_ip)
                    failure = EventServiceError(401, "Invalid workload credentials")
                elif now < not_before or now >= expires_at:
                    _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                           action="event.ingestion.denied", outcome="denied", reason="credential_expired_or_inactive",
                           request_id=request_id, source_ip=source_ip)
                    failure = EventServiceError(401, "Invalid workload credentials")
                elif abs(signed_at - int(now.timestamp())) > CLOCK_SKEW_SECONDS:
                    _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                           action="event.ingestion.denied", outcome="denied", reason="request_timestamp_outside_window",
                           request_id=request_id, source_ip=source_ip)
                    failure = EventServiceError(401, "Invalid workload credentials")
                else:
                    if postgres:
                        inserted = connection.execute(
                            "SELECT sentinel_accept_collector_nonce(?)", (nonce,),
                        ).fetchone()[0]
                    else:
                        connection.execute(
                            "DELETE FROM event_workload_nonces WHERE expires_at<=?", (now_text,),
                        )
                        inserted = connection.execute(
                            """INSERT OR IGNORE INTO event_workload_nonces
                               (tenant_id,key_id,nonce,expires_at) VALUES(?,?,?,?)""",
                            (tenant_id, key_id, nonce, utc_text(now + timedelta(seconds=NONCE_TTL_SECONDS))),
                        ).rowcount
                    if not inserted:
                        _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                               action="event.ingestion.denied", outcome="denied", reason="request_nonce_replayed",
                               request_id=request_id, source_ip=source_ip)
                        failure = EventServiceError(409, "Request replay rejected")
                    else:
                        try:
                            submission, canonical_body = _parse_submission(raw_body)
                        except EventServiceError as exc:
                            _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                                   action="event.ingestion.denied", outcome="denied", reason="invalid_event_payload",
                                   request_id=request_id, source_ip=source_ip)
                            failure = exc
                        else:
                            content_digest = hashlib.sha256(canonical_body).hexdigest()
                            existing = connection.execute(
                                """SELECT event_id,ingestion_id,raw_payload_ref,content_sha256
                                   FROM security_events WHERE tenant_id=? AND source_id=?
                                     AND source_instance_id=? AND idempotency_key=?
                                     AND record_kind='normalized'""",
                                (tenant_id, key["source_id"], key["source_instance_id"],
                                 submission.idempotency_key),
                            ).fetchone()
                            if existing is None:
                                existing = connection.execute(
                                    """SELECT event_id,content_sha256,ingestion_id,raw_payload_ref
                                       FROM event_outbox_identities
                                       WHERE tenant_id=? AND source_id=? AND source_instance_id=?
                                         AND idempotency_sha256=? AND archived_at IS NOT NULL""",
                                    (tenant_id, key["source_id"], key["source_instance_id"],
                                     hashlib.sha256(submission.idempotency_key.encode("utf-8")).hexdigest()),
                                ).fetchone()
                            if existing:
                                if existing["content_sha256"] != content_digest:
                                    _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                                           action="event.ingestion.conflict", outcome="denied",
                                           reason="idempotency_key_content_conflict", request_id=request_id,
                                           source_ip=source_ip, resource_id=existing["event_id"])
                                    failure = EventServiceError(409, "Idempotency key conflicts with an accepted event")
                                else:
                                    _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                                           action="event.ingestion.duplicate", outcome="success",
                                           reason="idempotent_duplicate", request_id=request_id,
                                           source_ip=source_ip, resource_id=existing["event_id"])
                                    result = {
                                        "event_id": existing["event_id"],
                                        "raw_event_id": None,
                                        "ingestion_id": existing["ingestion_id"],
                                        "raw_payload_ref": existing["raw_payload_ref"],
                                        "duplicate": True,
                                        "correlation_id": request_id,
                                    }
                            elif backlog_full(connection, tenant_id):
                                _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                                       action="event.ingestion.backpressure", outcome="denied",
                                       reason="local_outbox_backlog_full", request_id=request_id, source_ip=source_ip)
                                failure = EventServiceError(
                                    429, "Tenant handoff backlog full; retry with the same idempotency key and a fresh nonce",
                                )
                            else:
                                event_time = canonical_event_time(submission.event_time)
                                time_quality = _time_quality(submission, now)
                                observed_at = utc_text(now)
                                ingestion_id = "ing_" + uuid4().hex
                                raw_event_id = "evt_" + uuid4().hex
                                event_id = "evt_" + uuid4().hex
                                evidence_id = "evd_" + uuid4().hex
                                raw_digest = hashlib.sha256(raw_body).hexdigest()
                                normalized = normalize_source_payload(submission.source_payload)
                                normalizer_version = _normalizer_version(submission.source_payload)
                                event_time_dt = (datetime.fromisoformat(
                                    submission.event_time.replace("Z", "+00:00"))
                                    if submission.event_time else None)
                                event_dt = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
                                severity_label = {0: "info", 1: "info", 2: "low", 3: "medium",
                                                  4: "high", 5: "critical"}.get(
                                    normalized["severity"]["normalized"], "unknown")
                                canonical_event = CanonicalSecurityEvent(
                                    event_id=event_id, tenant_id=tenant_id,
                                    source=EventSource(
                                        source_id=key["source_id"],
                                        source_instance_id=key["source_instance_id"],
                                        product=key["source_product"],
                                        product_version=key["source_product_version"],
                                        connector_id=key["connector_id"],
                                        workload_id=key["workload_id"],
                                    ),
                                    source_event_id=submission.source_event_id,
                                    native_event=normalized.get("native_event"),
                                    idempotency_key=submission.idempotency_key,
                                    event_time=event_time_dt, observed_at=event_dt,
                                    ingested_at=event_dt, processed_at=event_dt,
                                    time_quality=TimeQuality(status=time_quality),
                                    category=normalized["category"], summary=normalized["summary"],
                                    action_outcome=ActionOutcome(
                                        action=normalized["activity"], outcome=normalized["outcome"]),
                                    risk=Risk(severity=severity_label),
                                    evidence=[EvidenceReference(
                                        evidence_id=evidence_id, digest_sha256=raw_digest)],
                                    raw_source_payload=submission.source_payload.model_dump(mode="json"),
                                    canonical_payload=normalized,
                                    provenance=Provenance(
                                        collection_method="signed_connector_push",
                                        trust_status="validated",
                                        source_cursor=submission.source_event_id,
                                        lineage=[raw_event_id]),
                                    parser_version=ParserVersion(
                                        parser="sentinel-generic-source/1",
                                        normalizer=normalizer_version),
                                    correlation_id=request_id,
                                )
                                normalized_json = json.dumps(
                                    normalized, ensure_ascii=False, allow_nan=False,
                                    sort_keys=True, separators=(",", ":"),
                                )
                                original_source_json = json.dumps(
                                    {"source_event_id": submission.source_event_id,
                                     "event_time_text": submission.event_time,
                                     "schema_version": submission.schema_version},
                                    ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                                )
                                retention_class = "security_telemetry_default"
                                raw_provenance_json = json.dumps(
                                    {"collection_method": "signed_connector_push",
                                     "source_cursor": submission.source_event_id,
                                     "trust_status": "authenticated_workload"},
                                    sort_keys=True, separators=(",", ":"),
                                )
                                normalized_provenance_json = json.dumps(
                                    {"collection_method": "signed_connector_push",
                                     "source_cursor": submission.source_event_id,
                                     "parser": {"name": "sentinel-generic-source", "version": "1"},
                                     "transformation_lineage": [raw_event_id],
                                     "trust_status": "validated"},
                                    sort_keys=True, separators=(",", ":"),
                                )
                                connection.execute(
                                    """INSERT INTO raw_event_payloads
                                       (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
                                       VALUES(?,?,?,?,?,'security_telemetry_default')""",
                                    (tenant_id, evidence_id, raw_body, raw_digest, observed_at),
                                )
                                tail = (
                                    key["workload_id"], key["source_id"],
                                    key["source_instance_id"], key["source_product"],
                                    key["source_product_version"], key["connector_id"],
                                    submission.source_event_id, submission.idempotency_key,
                                    event_time, time_quality, observed_at, observed_at,
                                    request_id, "1.0.0",
                                )
                                record_columns = """(tenant_id,event_id,ingestion_id,record_kind,
                                    workload_id,source_id,source_instance_id,source_product,
                                    source_product_version,connector_id,source_event_id,idempotency_key,
                                    event_time,time_quality,observed_at,ingested_at,correlation_id,
                                    schema_version,normalizer_version,original_source_json,provenance_json,
                                    retention_class,payload_json,raw_payload_ref,content_sha256)"""
                                connection.execute(
                                    f"INSERT INTO security_events {record_columns} VALUES({','.join('?' for _ in range(25))})",
                                    (tenant_id, raw_event_id, ingestion_id, "raw_observation",
                                     *tail, "none", original_source_json, raw_provenance_json,
                                     retention_class, None, evidence_id, content_digest),
                                )
                                connection.execute(
                                    f"INSERT INTO security_events {record_columns} VALUES({','.join('?' for _ in range(25))})",
                                    (tenant_id, event_id, ingestion_id, "normalized",
                                     *tail, normalizer_version, original_source_json,
                                     normalized_provenance_json, retention_class,
                                     normalized_json, evidence_id, content_digest),
                                )
                                _audit(connection, tenant_id=tenant_id, workload_id=key["workload_id"],
                                       action="event.ingested", outcome="success", reason="accepted",
                                       request_id=request_id, source_ip=source_ip, resource_id=event_id)
                                EVENT_OUTBOX.enqueue(connection, canonical_event)
                                # Correlation outbox enqueue is savepoint-isolated
                                # and best-effort: it must never reject or delay
                                # event ingestion even if correlation is unavailable.
                                try:
                                    connection.execute("SAVEPOINT correlation_outbox")
                                    CORRELATION_OUTBOX.enqueue(connection, canonical_event)
                                    connection.execute("RELEASE SAVEPOINT correlation_outbox")
                                except sqlite3.Error:
                                    connection.execute("ROLLBACK TO SAVEPOINT correlation_outbox")
                                detection = process_detection_for_canonical_event(
                                    connection, event=canonical_event,
                                    ingestion_id=ingestion_id, raw_payload_ref=evidence_id,
                                    request_id=request_id, source_ip=source_ip,
                                )
                                connection.execute(
                                    """INSERT INTO accepted_ingestion_usage
                                       (tenant_id,ingestion_id,workload_id,source_id,accepted_at,accepted_bytes,processing_us)
                                       VALUES(?,?,?,?,?,?,?)""",
                                    (tenant_id, ingestion_id, key["workload_id"], key["source_id"],
                                     observed_at, len(raw_body), (perf_counter_ns() - started_ns) // 1000),
                                )
                                result = {
                                    "event_id": event_id,
                                    "raw_event_id": raw_event_id,
                                    "ingestion_id": ingestion_id,
                                    "raw_payload_ref": evidence_id,
                                    "duplicate": False,
                                    "correlation_id": request_id,
                                    "detection": detection,
                                }
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Event persistence unavailable; retry with the same idempotency key") from exc
    finally:
        connection.close()
    if failure:
        raise failure
    return result


def _event_dict(row):
    return {
        "event_id": row["event_id"],
        "ingestion_id": row["ingestion_id"],
        "tenant_id": row["tenant_id"],
        "schema_version": row["schema_version"],
        "record_kind": row["record_kind"],
        "source": {
            "source_id": row["source_id"],
            "source_instance_id": row["source_instance_id"],
            "product": row["source_product"],
            "product_version": row["source_product_version"],
            "connector_id": row["connector_id"],
            "workload_id": row["workload_id"],
        },
        "source_event_id": row["source_event_id"],
        "event_time": row["event_time"],
        "time_quality": row["time_quality"],
        "observed_at": row["observed_at"],
        "ingested_at": row["ingested_at"],
        "correlation_id": row["correlation_id"],
        "idempotency_key": row["idempotency_key"],
        "normalizer_version": row["normalizer_version"],
        "original_source": json.loads(row["original_source_json"]),
        "provenance": json.loads(row["provenance_json"]),
        "retention": {
            "class": row["retention_class"],
            "policy": row["retention_class"],
        },
        "payload": json.loads(row["payload_json"]),
        "raw_payload_ref": row["raw_payload_ref"],
    }


def list_events(*, tenant_id, limit=50, offset=0, source_id=None,
                since=None, until=None, actor_id, request_id, source_ip):
    connection = _open_connection("Event query unavailable")
    try:
        with transaction(connection):
            clauses = ["tenant_id=?", "record_kind='normalized'"]
            values = [tenant_id]
            if source_id:
                clauses.append("source_id=?")
                values.append(source_id)
            if since:
                clauses.append("ingested_at>=?")
                values.append(since)
            if until:
                clauses.append("ingested_at<=?")
                values.append(until)
            rows = connection.execute(
                "SELECT * FROM security_events WHERE " + " AND ".join(clauses)
                + " ORDER BY ingested_at DESC,event_id DESC LIMIT ? OFFSET ?",
                (*values, limit, offset),
            ).fetchall()
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=actor_id,
                action="event.query", resource_type="event_query", resource_id=source_id,
                request_id=request_id, source_ip=source_ip, outcome="success",
                reason="normalized_events_read",
            )
        return [_event_dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Event query unavailable") from exc
    finally:
        connection.close()


def get_event(*, tenant_id, event_id, actor_id, request_id, source_ip):
    connection = _open_connection("Event query unavailable")
    try:
        with transaction(connection):
            row = connection.execute(
                """SELECT * FROM security_events
                   WHERE tenant_id=? AND event_id=? AND record_kind='normalized'""",
                (tenant_id, event_id),
            ).fetchone()
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="user", actor_id=actor_id,
                action="event.read" if row else "event.read.not_found",
                resource_type="security_event", resource_id=event_id,
                request_id=request_id, source_ip=source_ip,
                outcome="success" if row else "denied",
                reason="normalized_event_read" if row else "event_not_found_in_tenant",
            )
        return _event_dict(row) if row else None
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Event query unavailable") from exc
    finally:
        connection.close()


def replay_event(*, tenant_id, event_id, actor_id, request_id, source_ip):
    failure = None
    connection = _open_connection("Event replay unavailable")
    try:
        result = None
        with transaction(connection):
            row = connection.execute(
                """SELECT e.*,r.body,r.sha256 FROM security_events e
                   JOIN raw_event_payloads r
                     ON r.tenant_id=e.tenant_id AND r.evidence_id=e.raw_payload_ref
                   WHERE e.tenant_id=? AND e.event_id=? AND e.record_kind='normalized'""",
                (tenant_id, event_id),
            ).fetchone()
            if row is None:
                return None
            if hashlib.sha256(row["body"]).hexdigest() != row["sha256"]:
                append_event_audit(
                    connection, tenant_id=tenant_id, actor_type="user", actor_id=actor_id,
                    action="event.replay.integrity_failure", resource_type="security_event",
                    resource_id=event_id, request_id=request_id, source_ip=source_ip,
                    outcome="failure", reason="raw_payload_digest_mismatch",
                )
                failure = EventServiceError(409, "Stored source payload integrity check failed")
            elif row["normalizer_version"] not in (NORMALIZER_VERSION, NATIVE_NORMALIZER_VERSION):
                append_event_audit(
                    connection, tenant_id=tenant_id, actor_type="user", actor_id=actor_id,
                    action="event.replay.failed", resource_type="security_event",
                    resource_id=event_id, request_id=request_id, source_ip=source_ip,
                    outcome="failure", reason="normalizer_version_unavailable",
                )
                failure = EventServiceError(409, "Stored event normalizer version is unavailable")
            else:
                try:
                    submission, _ = _parse_submission(row["body"])
                    if _normalizer_version(submission.source_payload) != row["normalizer_version"]:
                        raise EventServiceError(409, "Stored normalizer does not match source payload")
                    normalized = normalize_source_payload(submission.source_payload)
                except EventServiceError:
                    append_event_audit(
                        connection, tenant_id=tenant_id, actor_type="user", actor_id=actor_id,
                        action="event.replay.failed", resource_type="security_event",
                        resource_id=event_id, request_id=request_id, source_ip=source_ip,
                        outcome="failure", reason="stored_source_payload_invalid",
                    )
                    failure = EventServiceError(409, "Stored source payload cannot be replayed")
                else:
                    append_event_audit(
                        connection, tenant_id=tenant_id, actor_type="user", actor_id=actor_id,
                        action="event.replayed", resource_type="security_event", resource_id=event_id,
                        request_id=request_id, source_ip=source_ip, outcome="success",
                        reason="read_only_replay_no_downstream_side_effects",
                    )
                    result = {
                        "replay_id": "rpl_" + uuid4().hex,
                        "event_id": event_id,
                        "normalizer_version": row["normalizer_version"],
                        "payload": normalized,
                        "side_effects": "none",
                    }
        if failure:
            raise failure
        return result
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Event replay unavailable") from exc
    finally:
        connection.close()
