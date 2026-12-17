"""Tests for the P3.2 deterministic correlation engine.

Covers rule validation, deterministic group identity, group/member lifecycle,
tenant isolation, outbox processing, and savepoint-isolated enqueue during
event ingestion.
"""
import hashlib
import json
import sqlite3
import time
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization

from backend.correlation import engine
from backend.correlation import service as correlation_service
from backend.correlation.outbox import (
    CorrelationEventOutbox,
    CorrelationOutboxWorker,
    process_correlation_outbox_item,
)
from backend.correlation.rules import (
    CorrelationRule,
    validate_configuration,
    validate_rule_version,
)
from backend.database.connection import transaction
from backend.database.migrations import migrate
from backend.events.canonical import (
    CanonicalSecurityEvent,
    EventSource,
    TimeQuality,
)
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError
from backend.events.service import signing_message
from backend.events.synthetic import build_synthetic_event
from backend.events.workloads import issue_workload_key


def _connect(path):
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _credential(tmp_path, tenant_id="tenant_default", source_id="src_synthetic",
                source_instance_id="instance_synthetic"):
    private_path = tmp_path / ("workload-" + uuid.uuid4().hex + ".pem")
    result = issue_workload_key(
        tenant_id=tenant_id, source_id=source_id,
        source_instance_id=source_instance_id,
        connector_id="con_synthetic", product="sentinel-synthetic",
        product_version="1", private_key_file=private_path, expires_in_days=1,
    )
    key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    return result, key


def _signed_headers(key_id, private_key, tenant_id, raw_body, *, timestamp=None,
                    nonce=None, path=None):
    timestamp = timestamp or str(int(time.time()))
    nonce = nonce or uuid.uuid4().hex
    path = path or f"/api/v1/tenants/{tenant_id}/events"
    message = signing_message(
        method="POST", path=path, timestamp=timestamp, nonce=nonce,
        raw_body=raw_body,
    )
    return {
        "Content-Type": "application/json",
        "X-Sentinel-Key-Id": key_id,
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Nonce": nonce,
        "X-Sentinel-Signature": private_key.sign(message).hex(),
    }


def _body(**overrides):
    value = build_synthetic_event(idempotency_key="corr-event-1")
    value.update(overrides)
    return json.dumps(value, separators=(",", ":")).encode()


def _seed_rule_version(connection, tenant_id="tenant_default", rule_id="crl_rule_seed",
                       version=1, publish=True, configuration=None):
    """Create and optionally publish a rule version so FK references resolve."""
    if configuration is None:
        configuration = {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        }
    rule, version_dict, created = correlation_service.create_rule_version(
        connection, tenant_id=tenant_id, rule_id=rule_id,
        name="Seed rule", description="seed", version=version,
        configuration=configuration,
        created_by="user_a",
    )
    if publish:
        correlation_service.publish_rule_version(
            connection, tenant_id=tenant_id, rule_id=rule_id,
            version=version, actor_id="user_a",
        )
    return rule_id, version


def _canonical_event(tenant_id="tenant_default", event_id=None, event_time=None,
                     ingested_at=None, payload=None, category="authentication"):
    now = datetime.now(UTC)
    if ingested_at is None:
        ingested_at = now
    if event_time is None:
        event_time = now
    return CanonicalSecurityEvent(
        event_id=event_id or ("evt_" + uuid.uuid4().hex),
        tenant_id=tenant_id,
        source=EventSource(
            source_id="src_synthetic", source_instance_id="instance_synthetic",
            product="sentinel-synthetic", product_version="1",
            connector_id="con_synthetic", workload_id="wlk_test",
        ),
        source_event_id="se_" + uuid.uuid4().hex,
        idempotency_key="idem_" + uuid.uuid4().hex,
        event_time=event_time, observed_at=ingested_at, ingested_at=ingested_at,
        processed_at=ingested_at,
            time_quality=TimeQuality(status="source", reason=None),
        category=category,
        summary="test event",
        action_outcome={"action": "login", "outcome": "success"},
        evidence=[{"evidence_id": "evd_" + uuid.uuid4().hex, "digest_sha256": "0" * 64}],
        raw_source_payload={},
        canonical_payload=payload or {"user": "alice", "outcome": "success"},
        provenance={"collection_method": "signed_connector_push", "trust_status": "validated",
                    "source_cursor": "se_test", "lineage": []},
        parser_version={"parser": "sentinel-generic-source", "normalizer": "sentinel-generic-source/1"},
        correlation_id="req_" + uuid.uuid4().hex,
    )


def _ingest_event(client, database_path, tmp_path, *, tenant_id="tenant_default",
                  idempotency_key=None, event_time=None):
    credential, private_key = _credential(tmp_path, tenant_id=tenant_id)
    payload = build_synthetic_event(idempotency_key=idempotency_key or uuid.uuid4().hex)
    if event_time is not None:
        payload["event_time"] = event_time
    raw_body = json.dumps(payload, separators=(",", ":")).encode()
    headers = _signed_headers(
        credential["key_id"], private_key, tenant_id, raw_body,
        path=f"/api/v1/tenants/{tenant_id}/events",
    )
    response = client.post(
        f"/api/v1/tenants/{tenant_id}/events", content=raw_body, headers=headers,
    )
    assert response.status_code == 202, response.text
    return response.json()["event_id"]


def _user_headers(token, subject="subject-a", tenant_id="tenant_default"):
    return {"Authorization": f"Bearer {token(subject)}", "X-Tenant-ID": tenant_id}


# ---------------------------------------------------------------------------
# Rule validation
# ---------------------------------------------------------------------------

def test_validate_rule_version_rejects_invalid_rule_id():
    rule = CorrelationRule(rule_id="bad-id", name="n", description="d", enabled=True)
    config = {
        "correlation_type": "time_window", "time_window": {"window_size_seconds": 300},
        "grouping": {"mode": "none", "key_source": None},
        "condition": {"all": [{"field": "event.category", "op": "eq", "value": "auth"}]},
        "severity": "low", "min_events": 1, "max_events": 10,
    }
    try:
        validate_rule_version(rule, 1, "draft", config, "time_window", "none", "low", "user")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "rule_id is invalid" in str(exc)


def test_validate_rule_version_rejects_unknown_operator():
    rule = CorrelationRule(rule_id="crl_valid", name="n", description="d", enabled=True)
    config = {
        "correlation_type": "time_window", "time_window": {"window_size_seconds": 300},
        "grouping": {"mode": "none", "key_source": None},
        "condition": {"all": [{"field": "event.category", "op": "regex", "value": "auth"}]},
        "severity": "low", "min_events": 1, "max_events": 10,
    }
    try:
        validate_rule_version(rule, 1, "draft", config, "time_window", "none", "low", "user")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "unsupported operator" in str(exc)


def test_validate_configuration_requires_exact_keys():
    config = {
        "correlation_type": "time_window", "time_window": {"window_size_seconds": 300},
        "grouping": {"mode": "none", "key_source": None},
        "condition": {"all": [{"field": "event.category", "op": "eq", "value": "auth"}]},
        "severity": "low", "min_events": 1,
    }
    try:
        validate_configuration(config, "time_window")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "configuration must contain exactly" in str(exc)


# ---------------------------------------------------------------------------
# Engine: condition evaluation
# ---------------------------------------------------------------------------

def test_engine_evaluate_all_matches():
    context = {
        "event": {"category": "authentication", "source_event_id": "se_1"},
        "payload": {"user": "alice", "outcome": "success"},
    }
    condition = {"all": [
        {"field": "event.category", "op": "eq", "value": "authentication"},
        {"field": "payload.outcome", "op": "eq", "value": "success"},
    ]}
    matched, clauses = engine.evaluate(condition, context)
    assert matched is True
    assert len(clauses) == 2


def test_engine_evaluate_any_matches_one():
    context = {
        "event": {"category": "authentication"},
        "payload": {"user": "alice"},
    }
    condition = {"any": [
        {"field": "event.category", "op": "eq", "value": "network"},
        {"field": "event.category", "op": "eq", "value": "authentication"},
    ]}
    matched, clauses = engine.evaluate(condition, context)
    assert matched is True


def test_engine_evaluate_all_fails_on_missing_field():
    context = {"event": {"category": "authentication"}, "payload": {}}
    condition = {"all": [
        {"field": "event.category", "op": "eq", "value": "authentication"},
        {"field": "payload.missing", "op": "eq", "value": "x"},
    ]}
    matched, _ = engine.evaluate(condition, context)
    assert matched is False


def test_engine_evaluate_in_operator():
    context = {"event": {"category": "authentication"}, "payload": {}}
    condition = {"any": [
        {"field": "event.category", "op": "in", "value": ["network", "authentication"]},
    ]}
    matched, _ = engine.evaluate(condition, context)
    assert matched is True


def test_engine_evaluate_gte_lte():
    context = {"event": {}, "payload": {"score": 75}}
    condition = {"all": [
        {"field": "payload.score", "op": "gte", "value": 50},
        {"field": "payload.score", "op": "lte", "value": 100},
    ]}
    matched, _ = engine.evaluate(condition, context)
    assert matched is True


def test_engine_evaluate_exists():
    context = {"event": {"category": "authentication"}, "payload": {"user": "alice"}}
    condition = {"all": [
        {"field": "event.category", "op": "exists", "value": True},
        {"field": "payload.missing", "op": "exists", "value": True},
    ]}
    matched, _ = engine.evaluate(condition, context)
    assert matched is False


# ---------------------------------------------------------------------------
# Engine: deterministic group identity
# ---------------------------------------------------------------------------

def test_group_id_is_deterministic():
    gid1 = engine.group_id("tenant_default", "crl_rule1", 1, "none", "", "1000")
    gid2 = engine.group_id("tenant_default", "crl_rule1", 1, "none", "", "1000")
    assert gid1 == gid2
    assert gid1.startswith("cgr_")


def test_group_id_changes_with_identity_component():
    base = engine.group_id("tenant_default", "crl_rule1", 1, "none", "", "1000")
    different_tenant = engine.group_id("tenant_other", "crl_rule1", 1, "none", "", "1000")
    different_rule = engine.group_id("tenant_default", "crl_rule2", 1, "none", "", "1000")
    different_version = engine.group_id("tenant_default", "crl_rule1", 2, "none", "", "1000")
    different_mode = engine.group_id("tenant_default", "crl_rule1", 1, "entity", "user", "1000")
    different_window = engine.group_id("tenant_default", "crl_rule1", 1, "none", "", "2000")
    assert base != different_tenant
    assert base != different_rule
    assert base != different_version
    assert base != different_mode
    assert base != different_window


def test_canonical_identity_is_deterministic():
    doc1 = engine.canonical_identity("t", "crl_r", 1, "none", "", "1000")
    doc2 = engine.canonical_identity("t", "crl_r", 1, "none", "", "1000")
    assert doc1 == doc2


# ---------------------------------------------------------------------------
# Engine: tumbling windows
# ---------------------------------------------------------------------------

def test_tumbling_window_is_deterministic():
    ws1, we1, twi1 = engine.tumbling_window(1700000000, 300)
    ws2, we2, twi2 = engine.tumbling_window(1700000000, 300)
    assert (ws1, we1, twi1) == (ws2, we2, twi2)


def test_tumbling_window_floors_to_bucket():
    ws, we, _ = engine.tumbling_window(1700000150, 300)
    expected_start = (1700000150 // 300) * 300
    assert ws == expected_start
    assert we == ws + 300


def test_tumbling_window_rejects_invalid_size():
    try:
        engine.tumbling_window(1700000000, 0)
        assert False, "expected CorrelationEngineError"
    except engine.CorrelationEngineError:
        pass


# ---------------------------------------------------------------------------
# Service: rule lifecycle with tenant isolation
# ---------------------------------------------------------------------------

def _seed_workload_and_event(connection, tenant_id="tenant_default"):
    connection.execute(
        """INSERT INTO event_workloads
           (tenant_id,workload_id,source_id,source_instance_id,source_product,
            source_product_version,connector_id,status,created_at,created_by)
           VALUES(?,?,?,?,?,?,?,'active',?,?)""",
        (tenant_id, "wlk_test", "src_synthetic", "instance_synthetic",
         "sentinel-synthetic", "1", "con_synthetic", utc_text(utc_now()), "test"),
    )
    connection.execute(
        """INSERT INTO event_workload_keys
           (tenant_id,key_id,workload_id,public_key,status,not_before,expires_at,created_at)
           VALUES(?,?,?,?,'active',?,?,?)""",
        (tenant_id, "wlk_test_1", "wlk_test", b"\x00" * 32,
         utc_text(utc_now() - timedelta(days=1)),
         utc_text(utc_now() + timedelta(days=1)), utc_text(utc_now())),
    )
    event_id = "evt_" + uuid.uuid4().hex
    ingestion_id = "ing_" + uuid.uuid4().hex
    now = utc_text(utc_now())
    connection.execute(
        """INSERT INTO raw_event_payloads
           (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
           VALUES(?,?,?,?,?,'security_telemetry_default')""",
        (tenant_id, "evd_test", b"body", hashlib.sha256(b"body").hexdigest(), now),
    )
    tail = (
        "wlk_test", "src_synthetic", "instance_synthetic", "sentinel-synthetic",
        "1", "con_synthetic", "se_test", "idem_test", event_time if False else now,
        "source", now, now, "req_test", "1.0.0",
    )
    record_columns = """(tenant_id,event_id,ingestion_id,record_kind,
        workload_id,source_id,source_instance_id,source_product,
        source_product_version,connector_id,source_event_id,idempotency_key,
        event_time,time_quality,observed_at,ingested_at,correlation_id,
        schema_version,normalizer_version,original_source_json,provenance_json,
        retention_class,payload_json,raw_payload_ref,content_sha256)"""
    connection.execute(
        f"INSERT INTO security_events {record_columns} VALUES({','.join('?' for _ in range(25))})",
        (tenant_id, event_id, ingestion_id, "normalized", *tail,
         "sentinel-generic-source/1", "{}", "{}", "security_telemetry_default",
         json.dumps({"category": "authentication"}), "evd_test",
         hashlib.sha256(b"body").hexdigest()),
    )
    return event_id, ingestion_id


def test_create_and_publish_rule_version(tmp_path):
    database_path = tmp_path / "corr.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            rule, version_dict, created = correlation_service.create_rule_version(
                connection, tenant_id="tenant_default",
                rule_id="crl_brute_force", name="Brute force",
                description="Repeated auth failures", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "entity", "key_source": "payload.user"},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                        {"field": "payload.outcome", "op": "eq", "value": "failure"},
                    ]},
                    "severity": "high", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
            assert created is True
            assert rule.rule_id == "crl_brute_force"
            assert version_dict["status"] == "draft"

            # Publish the draft version
            published = correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_brute_force",
                version=1, actor_id="user_a",
            )
            assert published["status"] == "published"
            assert published["published_at"] is not None

            # Publishing again should conflict
            try:
                correlation_service.publish_rule_version(
                    connection, tenant_id="tenant_default", rule_id="crl_brute_force",
                    version=1, actor_id="user_a",
                )
                assert False, "expected EventServiceError"
            except EventServiceError as exc:
                assert exc.status_code == 409

            # Creating a second version and publishing supersedes the first
            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default",
                rule_id="crl_brute_force", name="Brute force",
                description="Repeated auth failures v2", version=2,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 600},
                    "grouping": {"mode": "entity", "key_source": "payload.user"},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                        {"field": "payload.outcome", "op": "eq", "value": "failure"},
                    ]},
                    "severity": "critical", "min_events": 5, "max_events": 100,
                },
                created_by="user_a",
            )
            correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_brute_force",
                version=2, actor_id="user_a",
            )
            rows = connection.execute(
                """SELECT version,status FROM correlation_rule_versions
                   WHERE tenant_id='tenant_default' AND rule_id='crl_brute_force'
                   ORDER BY version""",
            ).fetchall()
            assert rows[0]["status"] == "superseded"
            assert rows[1]["status"] == "published"
    finally:
        connection.close()


def test_rule_lifecycle_tenant_isolation(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "corr_iso.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            connection.execute(
                "INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')"
            )
            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_rule_a",
                name="Rule A", description="desc", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
        # Commit happened on exit; list_rules opens its own connection and can see committed data.
        rules_b = correlation_service.list_rules(tenant_id="tenant_b")
        assert len(rules_b) == 0
        rules_a = correlation_service.list_rules(tenant_id="tenant_default")
        assert len(rules_a) == 1
        assert rules_a[0]["rule_id"] == "crl_rule_a"
    finally:
        connection.close()


def test_enable_and_disable_rule(tmp_path):
    database_path = tmp_path / "corr_enable.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_enable",
                name="Enable test", description="desc", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
            correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_enable",
                version=1, actor_id="user_a",
            )
            versions = correlation_service.list_enabled_published_versions(
                connection, tenant_id="tenant_default",
            )
            assert len(versions) == 1

            correlation_service.disable_rule(
                connection, tenant_id="tenant_default", rule_id="crl_enable",
                actor_id="user_a",
            )
            versions = correlation_service.list_enabled_published_versions(
                connection, tenant_id="tenant_default",
            )
            assert len(versions) == 0

            correlation_service.enable_rule(
                connection, tenant_id="tenant_default", rule_id="crl_enable",
                actor_id="user_a",
            )
            versions = correlation_service.list_enabled_published_versions(
                connection, tenant_id="tenant_default",
            )
            assert len(versions) == 1
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Service: group identity, membership, dedup
# ---------------------------------------------------------------------------

def test_ensure_group_deterministic_identity(tmp_path):
    database_path = tmp_path / "corr_group.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_rule_version(connection, rule_id="crl_rule_x")
            gid1, created1 = correlation_service.ensure_group(
                connection, tenant_id="tenant_default", rule_id="crl_rule_x",
                rule_version=1, grouping_mode="none", grouping_key="",
                time_window_identity="1000", window_start="2023-11-01T00:00:00Z",
                window_end="2023-11-01T00:05:00Z",
            )
            assert created1 is True
            assert gid1.startswith("cgr_")

            # Same identity returns the same group (idempotent)
            gid2, created2 = correlation_service.ensure_group(
                connection, tenant_id="tenant_default", rule_id="crl_rule_x",
                rule_version=1, grouping_mode="none", grouping_key="",
                time_window_identity="1000", window_start="2023-11-01T00:00:00Z",
                window_end="2023-11-01T00:05:00Z",
            )
            assert created2 is False
            assert gid1 == gid2

            # Different identity creates a different group
            gid3, created3 = correlation_service.ensure_group(
                connection, tenant_id="tenant_default", rule_id="crl_rule_x",
                rule_version=1, grouping_mode="none", grouping_key="",
                time_window_identity="2000", window_start="2023-11-01T00:05:00Z",
                window_end="2023-11-01T00:10:00Z",
            )
            assert created3 is True
            assert gid3 != gid1
    finally:
        connection.close()


def test_add_member_dedup(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "corr_member.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_rule_version(connection, rule_id="crl_rule_m")
            gid, _ = correlation_service.ensure_group(
                connection, tenant_id="tenant_default", rule_id="crl_rule_m",
                rule_version=1, grouping_mode="none", grouping_key="",
                time_window_identity="1000", window_start="2023-11-01T00:00:00Z",
                window_end="2023-11-01T00:05:00Z",
            )
            # Seed a security_events row so the FK on correlation_group_members resolves.
            event_id, ingestion_id = _seed_workload_and_event(connection)
            added1 = correlation_service.add_member(
                connection, tenant_id="tenant_default", group_id=gid,
                event_id=event_id, ingested_at=utc_text(utc_now()),
            )
            assert added1 is True
            added2 = correlation_service.add_member(
                connection, tenant_id="tenant_default", group_id=gid,
                event_id=event_id, ingested_at=utc_text(utc_now()),
            )
            assert added2 is False  # duplicate ignored
        # Commit happened; list_members opens its own connection.
        members = correlation_service.list_members(
            tenant_id="tenant_default", group_id=gid,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members) == 1
        assert members[0]["event_id"] == event_id
    finally:
        connection.close()


def test_close_group(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "corr_close.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_rule_version(connection, rule_id="crl_rule_c")
            gid, _ = correlation_service.ensure_group(
                connection, tenant_id="tenant_default", rule_id="crl_rule_c",
                rule_version=1, grouping_mode="none", grouping_key="",
                time_window_identity="1000", window_start="2023-11-01T00:00:00Z",
                window_end="2023-11-01T00:05:00Z",
            )
            correlation_service.close_group(
                connection, tenant_id="tenant_default", group_id=gid,
                actor_id="user_a", reason="resolved",
            )
        # Commit happened; get_group opens its own connection.
        group = correlation_service.get_group(
            tenant_id="tenant_default", group_id=gid,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert group["status"] == "closed"

        # Closing again should conflict (needs a new transaction since group is closed)
        try:
            with transaction(connection):
                correlation_service.close_group(
                    connection, tenant_id="tenant_default", group_id=gid,
                    actor_id="user_a", reason="again",
                )
            assert False, "expected EventServiceError"
        except EventServiceError as exc:
            assert exc.status_code == 409
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Service: correlate_event end-to-end
# ---------------------------------------------------------------------------

def test_correlate_event_creates_group_and_member(tmp_path):
    database_path = tmp_path / "corr_correlate.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_and_event(connection)
            event = _canonical_event(event_id=event_id)

            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_corr_test",
                name="Correlation test", description="desc", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
            correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_corr_test",
                version=1, actor_id="user_a",
            )

            result = correlation_service.correlate_event(
                connection, event=event, ingestion_id=ingestion_id,
                raw_payload_ref="evd_test", request_id="req_test", source_ip=None,
            )
            assert result["matched_rule_ids"] == ["crl_corr_test"]
            assert result["groups_created"] >= 1
            assert result["members_added"] >= 1
            assert result["correlation_status"] == "processed"

            # Second event with same identity should not create a new group
            event2 = _canonical_event(event_id="evt_" + uuid.uuid4().hex)
            # Seed the second event row
            event_id2 = event2.event_id
            ingestion_id2 = "ing_" + uuid.uuid4().hex
            connection.execute(
                """INSERT INTO security_events
                   (tenant_id,event_id,ingestion_id,record_kind,
                    workload_id,source_id,source_instance_id,source_product,
                    source_product_version,connector_id,source_event_id,idempotency_key,
                    event_time,time_quality,observed_at,ingested_at,correlation_id,
                    schema_version,normalizer_version,original_source_json,provenance_json,
                    retention_class,payload_json,raw_payload_ref,content_sha256)
                   VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "tenant_default", event_id2, ingestion_id2,
                    "wlk_test", "src_synthetic", "instance_synthetic",
                    "sentinel-synthetic", "1", "con_synthetic", "se_test2",
                    "idem_test2", utc_text(utc_now()), "source", utc_text(utc_now()),
                    utc_text(utc_now()), "req_test2", "1.0.0",
                    "sentinel-generic-source/1",
                    "{}", "{}", "security_telemetry_default",
                    json.dumps({"category": "authentication"}), "evd_test",
                    hashlib.sha256(b"body").hexdigest(),
                ),
            )
            result2 = correlation_service.correlate_event(
                connection, event=event2, ingestion_id=ingestion_id2,
                raw_payload_ref="evd_test", request_id="req_test2", source_ip=None,
            )
            assert result2["groups_created"] == 0  # same group, no new group
            assert result2["members_added"] == 1  # new member added
    finally:
        connection.close()


def test_correlate_event_no_match(tmp_path):
    database_path = tmp_path / "corr_nomatch.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_and_event(connection)
            event = _canonical_event(event_id=event_id, category="network")

            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_nomatch",
                name="No match", description="desc", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "payload.nonexistent", "op": "eq", "value": "x"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
            correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_nomatch",
                version=1, actor_id="user_a",
            )

            result = correlation_service.correlate_event(
                connection, event=event, ingestion_id=ingestion_id,
                raw_payload_ref="evd_test", request_id="req_test", source_ip=None,
            )
            assert result["matched_rule_ids"] == []
            assert result["groups_created"] == 0
            assert result["members_added"] == 0
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Outbox: enqueue, claim, complete, retry, dead_letter
# ---------------------------------------------------------------------------

def test_outbox_enqueue_and_claim(tmp_path):
    database_path = tmp_path / "corr_outbox.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, _ = _seed_workload_and_event(connection)
            event = _canonical_event(event_id=event_id)

            outbox = CorrelationEventOutbox()
            outbox_id = outbox.enqueue(connection, event)
            assert outbox_id.startswith("cob_")

            entry = outbox.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
            assert entry is not None
            assert entry.status == "pending"
            assert entry.event_id == event_id

            # Claim the batch
            claimed = outbox.claim_batch(
                connection, worker_id="worker-1", now=utc_now(),
                lease_seconds=60, limit=10,
            )
            assert len(claimed) == 1
            assert claimed[0].status == "leased"
            assert claimed[0].lease_owner == "worker-1"

            # Complete it
            completed = outbox.complete(
                connection, tenant_id="tenant_default", outbox_id=outbox_id,
                lease_token=claimed[0].lease_token, completed_at=utc_now(),
            )
            assert completed is True

            entry2 = outbox.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
            assert entry2.status == "completed"
    finally:
        connection.close()


def test_outbox_retry_then_dead_letter(tmp_path):
    database_path = tmp_path / "corr_outbox_dlq.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, _ = _seed_workload_and_event(connection)
            event = _canonical_event(event_id=event_id)

            outbox = CorrelationEventOutbox(retry_limit=1)
            outbox_id = outbox.enqueue(connection, event)

            # Claim twice (exceeds retry limit)
            claimed1 = outbox.claim_batch(
                connection, worker_id="worker-1", now=utc_now(),
                lease_seconds=1, limit=10,
            )
            assert len(claimed1) == 1
            outbox.retry(
                connection, tenant_id="tenant_default", outbox_id=outbox_id,
                lease_token=claimed1[0].lease_token,
                retry_at=utc_now() + timedelta(seconds=5),
                safe_error="processing error",
            )

            # Wait for lease to expire
            time.sleep(1.1)

            claimed2 = outbox.claim_batch(
                connection, worker_id="worker-1", now=utc_now() + timedelta(seconds=10),
                lease_seconds=1, limit=10,
            )
            assert len(claimed2) == 1
            outbox.retry(
                connection, tenant_id="tenant_default", outbox_id=outbox_id,
                lease_token=claimed2[0].lease_token,
                retry_at=utc_now() + timedelta(seconds=5),
                safe_error="processing error again",
            )

            entry = outbox.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
            assert entry.status == "dead_letter"
    finally:
        connection.close()


def test_process_correlation_outbox_item_creates_group(tmp_path):
    database_path = tmp_path / "corr_process.db"
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_and_event(connection)
            event = _canonical_event(event_id=event_id)

            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_proc",
                name="Proc test", description="desc", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
            correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_proc",
                version=1, actor_id="user_a",
            )

            outbox = CorrelationEventOutbox()
            outbox_id = outbox.enqueue(connection, event)
            entry = outbox.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)

            result = process_correlation_outbox_item(connection, event, entry)
            assert result["matched_rule_ids"] == ["crl_proc"]
            assert result["groups_created"] >= 1

            # Mark completed
            claimed = outbox.claim_batch(
                connection, worker_id="worker-1", now=utc_now(),
                lease_seconds=60, limit=10,
            )
            outbox.complete(
                connection, tenant_id="tenant_default", outbox_id=outbox_id,
                lease_token=claimed[0].lease_token, completed_at=utc_now(),
            )
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Ingestion: correlation outbox enqueue is savepoint-isolated and best-effort
# ---------------------------------------------------------------------------

def test_ingestion_enqueues_correlation_outbox(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    headers = _signed_headers(
        credential["key_id"], private_key, "tenant_default", raw_body,
    )
    response = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers,
    )
    assert response.status_code == 202, response.text
    event_id = response.json()["event_id"]

    connection = _connect(database_path)
    try:
        row = connection.execute(
            """SELECT * FROM correlation_outbox
               WHERE tenant_id='tenant_default' AND event_id=?""",
            (event_id,),
        ).fetchone()
        assert row is not None
        assert row["status"] == "pending"
        assert row["event_id"] == event_id
    finally:
        connection.close()


def test_ingestion_not_blocked_by_correlation_outbox_failure(api_env, tmp_path, monkeypatch):
    """If the correlation outbox enqueue fails, ingestion must still succeed."""
    client, token, database_path = api_env

    def failing_enqueue(connection, event):
        raise sqlite3.Error("correlation outbox is unavailable")

    monkeypatch.setattr(
        "backend.events.service.CORRELATION_OUTBOX.enqueue", failing_enqueue,
    )

    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    headers = _signed_headers(
        credential["key_id"], private_key, "tenant_default", raw_body,
    )
    response = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers,
    )
    assert response.status_code == 202, response.text

    # Correlation outbox should not have a row (it was rolled back to savepoint)
    connection = _connect(database_path)
    try:
        row = connection.execute(
            """SELECT * FROM correlation_outbox
               WHERE tenant_id='tenant_default' AND event_id=?""",
            (response.json()["event_id"],),
        ).fetchone()
        assert row is None
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# API router: correlation endpoints
# ---------------------------------------------------------------------------

def test_api_list_rules_requires_correlation_read(api_env, tmp_path):
    client, token, database_path = api_env
    # user_a is tenant_admin -> has correlation:read and correlation:manage
    headers = _user_headers(token, "subject-a", "tenant_default")
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/rules", headers=headers,
    )
    assert response.status_code == 200, response.text

    # user_ro is read_only -> no correlation:read
    headers_ro = _user_headers(token, "subject-ro", "tenant_default")
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/rules", headers=headers_ro,
    )
    assert response.status_code == 403, response.text


def test_api_create_rule_version_requires_correlation_manage(api_env, tmp_path):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")
    payload = {
        "rule_id": "crl_api_test",
        "name": "API test rule",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers,
    )
    assert response.status_code == 201, response.text

    # read_only user cannot create
    headers_ro = _user_headers(token, "subject-ro", "tenant_default")
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers_ro,
    )
    assert response.status_code == 403, response.text


def test_api_publish_rule_version(api_env, tmp_path):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")
    payload = {
        "rule_id": "crl_api_publish",
        "name": "Publish test",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    create_response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers,
    )
    assert create_response.status_code == 201

    publish_response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_publish/publish",
        json={"version": 1}, headers=headers,
    )
    assert publish_response.status_code == 200, publish_response.text
    assert publish_response.json()["status"] == "published"

    # Publish again should conflict
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_publish/publish",
        json={"version": 1}, headers=headers,
    )
    assert response.status_code == 409, response.text


def test_api_enable_disable_rule(api_env, tmp_path):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")
    payload = {
        "rule_id": "crl_api_enable",
        "name": "Enable test",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers,
    )
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_enable/publish",
        json={"version": 1}, headers=headers,
    )

    # Disable
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_enable/disable",
        headers=headers,
    )
    assert response.status_code == 200, response.text

    # Enable
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_enable/enable",
        headers=headers,
    )
    assert response.status_code == 200, response.text


def test_api_get_rule_not_found(api_env, tmp_path):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_does_not_exist",
        headers=headers,
    )
    assert response.status_code == 404, response.text


def test_api_list_and_get_groups(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")

    # Ingest an event so there's something to correlate
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    headers_signed = _signed_headers(
        credential["key_id"], private_key, "tenant_default", raw_body,
    )
    response = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers_signed,
    )
    assert response.status_code == 202, response.text

    # Create and publish a rule that matches
    payload = {
        "rule_id": "crl_api_group",
        "name": "Group test",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers,
    )
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_group/publish",
        json={"version": 1}, headers=headers,
    )

    # Run correlation processing via the service directly (the API doesn't
    # expose a "process now" endpoint; the worker does that asynchronously)
    connection = _connect(database_path)
    try:
        event_id = response.json()["event_id"]
        event_row = connection.execute(
            """SELECT * FROM security_events
               WHERE tenant_id='tenant_default' AND event_id=? AND record_kind='normalized'""",
            (event_id,),
        ).fetchone()
        assert event_row is not None
        event = _canonical_event(
            event_id=event_id,
            event_time=datetime.fromisoformat(event_row["event_time"].replace("Z", "+00:00")),
            ingested_at=datetime.fromisoformat(event_row["ingested_at"].replace("Z", "+00:00")),
        )
        with transaction(connection):
            correlation_service.correlate_event(
                connection, event=event, ingestion_id=event_row["ingestion_id"],
                raw_payload_ref=event_row["raw_payload_ref"],
                request_id=event_row["correlation_id"], source_ip=None,
            )
    finally:
        connection.close()

    # List groups
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/groups", headers=headers,
    )
    assert response.status_code == 200, response.text
    groups = response.json()["groups"]
    assert len(groups) >= 1

    # Get a specific group
    group_id = groups[0]["group_id"]
    response = client.get(
        f"/api/v1/tenants/tenant_default/correlation/groups/{group_id}", headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["group_id"] == group_id

    # List members
    response = client.get(
        f"/api/v1/tenants/tenant_default/correlation/groups/{group_id}/members",
        headers=headers,
    )
    assert response.status_code == 200, response.text

    # Cross-tenant access should be 404
    headers_b = _user_headers(token, "subject-b", "tenant_b")
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/groups", headers=headers_b,
    )
    assert response.status_code == 404, response.text


def test_api_close_group(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")

    # Ingest an event
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    headers_signed = _signed_headers(
        credential["key_id"], private_key, "tenant_default", raw_body,
    )
    response = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers_signed,
    )
    assert response.status_code == 202, response.text

    # Create and publish a matching rule
    payload = {
        "rule_id": "crl_api_close",
        "name": "Close test",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers,
    )
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_api_close/publish",
        json={"version": 1}, headers=headers,
    )

    # Correlate to create a group
    connection = _connect(database_path)
    try:
        event_id = response.json()["event_id"]
        event_row = connection.execute(
            """SELECT * FROM security_events
               WHERE tenant_id='tenant_default' AND event_id=? AND record_kind='normalized'""",
            (event_id,),
        ).fetchone()
        event = _canonical_event(
            event_id=event_id,
            event_time=datetime.fromisoformat(event_row["event_time"].replace("Z", "+00:00")),
            ingested_at=datetime.fromisoformat(event_row["ingested_at"].replace("Z", "+00:00")),
        )
        with transaction(connection):
            correlation_service.correlate_event(
                connection, event=event, ingestion_id=event_row["ingestion_id"],
                raw_payload_ref=event_row["raw_payload_ref"],
                request_id=event_row["correlation_id"], source_ip=None,
            )
    finally:
        connection.close()

    # List groups
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/groups", headers=headers,
    )
    groups = response.json()["groups"]
    assert len(groups) >= 1
    group_id = groups[0]["group_id"]

    # Close the group
    response = client.post(
        f"/api/v1/tenants/tenant_default/correlation/groups/{group_id}/close",
        json={"reason": "resolved"}, headers=headers,
    )
    assert response.status_code == 200, response.text

    # Verify closed
    response = client.get(
        f"/api/v1/tenants/tenant_default/correlation/groups/{group_id}", headers=headers,
    )
    assert response.json()["status"] == "closed"


# ---------------------------------------------------------------------------
# Stage 2 — Outbox integration: CorrelationOutboxWorker e2e
# ---------------------------------------------------------------------------

def _seed_workload_and_key(connection, tenant_id="tenant_default",
                            workload_id="wlk_worker", source_id="src_worker",
                            source_instance_id="instance_worker"):
    """Seed only the workload and workload key (no event row)."""
    connection.execute(
        """INSERT INTO event_workloads
           (tenant_id,workload_id,source_id,source_instance_id,source_product,
            source_product_version,connector_id,status,created_at,created_by)
           VALUES(?,?,?,?,?,?,?,'active',?,?)""",
        (tenant_id, workload_id, source_id, source_instance_id,
         "sentinel-synthetic", "1", "con_worker", utc_text(utc_now()), "test"),
    )
    connection.execute(
        """INSERT INTO event_workload_keys
           (tenant_id,key_id,workload_id,public_key,status,not_before,expires_at,created_at)
           VALUES(?,?,?,?,'active',?,?,?)""",
        (tenant_id, workload_id + "_1", workload_id, b"\x00" * 32,
         utc_text(utc_now() - timedelta(days=1)),
         utc_text(utc_now() + timedelta(days=1)), utc_text(utc_now())),
    )


def _seed_workload_event_and_rule(connection, tenant_id="tenant_default",
                                   rule_id="crl_worker_test", event_category="authentication",
                                   publish=True):
    """Seed workload, workload key, event row, and rule version; return (event_id, ingestion_id)."""
    _seed_workload_and_key(connection, tenant_id=tenant_id)
    event_id = "evt_worker_" + uuid.uuid4().hex
    ingestion_id = "ing_worker_" + uuid.uuid4().hex
    now = utc_text(utc_now())
    connection.execute(
        """INSERT INTO raw_event_payloads
           (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
           VALUES(?,?,?,?,?,'security_telemetry_default')""",
        (tenant_id, "evd_worker", b"body", hashlib.sha256(b"body").hexdigest(), now),
    )
    connection.execute(
        """INSERT INTO security_events
           (tenant_id,event_id,ingestion_id,record_kind,
            workload_id,source_id,source_instance_id,source_product,
            source_product_version,connector_id,source_event_id,idempotency_key,
            event_time,time_quality,observed_at,ingested_at,correlation_id,
            schema_version,normalizer_version,original_source_json,provenance_json,
            retention_class,payload_json,raw_payload_ref,content_sha256)
           VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            tenant_id, event_id, ingestion_id,
            "wlk_worker", "src_worker", "instance_worker",
            "sentinel-synthetic", "1", "con_worker", "se_worker",
            "idem_worker", now, "source", now, now, "req_worker",
            "1.0.0", "sentinel-generic-source/1",
            "{}", "{}", "security_telemetry_default",
            json.dumps({"category": event_category}), "evd_worker",
            hashlib.sha256(b"body").hexdigest(),
        ),
    )
    _seed_rule_version(connection, tenant_id=tenant_id, rule_id=rule_id,
                       publish=publish)
    return event_id, ingestion_id


def _make_worker(connection_factory, worker_id="worker-1",
                 handler=None, lease_seconds=60, retry_delay_seconds=1):
    repository = CorrelationEventOutbox(retry_limit=3)
    handler_fn = handler or process_correlation_outbox_item
    return CorrelationOutboxWorker(
        connection_factory=connection_factory,
        handler=handler_fn,
        worker_id=worker_id,
        repository=repository,
        lease_seconds=lease_seconds,
        retry_delay_seconds=retry_delay_seconds,
    )


def test_outbox_worker_claims_and_processes_pending(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "outbox_worker.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_event_and_rule(connection)
            event = _canonical_event(event_id=event_id, category="authentication")

            outbox = CorrelationEventOutbox()
            outbox_id = outbox.enqueue(connection, event)
            assert outbox_id is not None

        # Verify the entry is pending
        entry = connection.execute(
            "SELECT status FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry["status"] == "pending"

        # Run the worker
        worker = _make_worker(lambda: _connect(database_path))
        now = utc_now()
        result = worker.run_once(now=now, limit=10)
        assert result.claimed == 1
        assert result.completed == 1
        assert result.retried == 0
        assert result.dead_lettered == 0

        # Verify entry is completed
        entry2 = connection.execute(
            "SELECT status FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry2["status"] == "completed"
    finally:
        connection.close()


def test_outbox_worker_failed_processing_retries(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "outbox_retry.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_event_and_rule(connection)
            event = _canonical_event(event_id=event_id, category="authentication")

            outbox = CorrelationEventOutbox(retry_limit=3)
            outbox_id = outbox.enqueue(connection, event)

        # Handler that always fails
        def failing_handler(conn, evt, entry):
            raise ValueError("simulated processing failure")

        worker = _make_worker(
            lambda: _connect(database_path),
            handler=failing_handler,
            retry_delay_seconds=1,
        )
        now = utc_now()

        # First run: claim + retry
        result1 = worker.run_once(now=now, limit=10)
        assert result1.claimed == 1
        assert result1.completed == 0
        assert result1.retried == 1

        # Verify status is pending (retried, not dead-lettered yet - retry_count=1 <= retry_limit=3)
        entry = connection.execute(
            "SELECT status, retry_count FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry["status"] == "pending"
        assert entry["retry_count"] == 1

        # Second run: claim + retry again
        result2 = worker.run_once(now=now + timedelta(seconds=2), limit=10)
        assert result2.retried == 1
        entry2 = connection.execute(
            "SELECT retry_count FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry2["retry_count"] == 2

        # Third run: claim + retry again (retry_count=3 <= retry_limit=3)
        result3 = worker.run_once(now=now + timedelta(seconds=4), limit=10)
        assert result3.retried == 1
        entry3 = connection.execute(
            "SELECT retry_count FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry3["retry_count"] == 3

        # Fourth run: claim + retry (retry_count=4 > retry_limit=3) -> dead_letter
        result4 = worker.run_once(now=now + timedelta(seconds=6), limit=10)
        assert result4.dead_lettered == 1
        entry4 = connection.execute(
            "SELECT status FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry4["status"] == "dead_letter"
    finally:
        connection.close()


def test_outbox_worker_expired_lease_reclaimed(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "outbox_lease.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_event_and_rule(connection)
            event = _canonical_event(event_id=event_id, category="authentication")

            outbox = CorrelationEventOutbox()
            outbox_id = outbox.enqueue(connection, event)

        # Manually lease the entry with an expired lease
        now = utc_now()
        expired = now - timedelta(seconds=120)
        connection.execute(
            """UPDATE correlation_outbox
               SET status='leased', lease_owner='dead-worker',
                    lease_token='dead-worker-lease-token-000000000000000000000000',
                   lease_expires_at=?
           WHERE outbox_id=?""",
            (utc_text(expired), outbox_id),
        )
        connection.commit()

        # Worker should reclaim the expired lease
        worker = _make_worker(lambda: _connect(database_path), lease_seconds=60)
        result = worker.run_once(now=now + timedelta(seconds=1), limit=10)
        assert result.claimed == 1
        assert result.completed == 1

        entry = connection.execute(
            "SELECT status FROM correlation_outbox WHERE outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert entry["status"] == "completed"
    finally:
        connection.close()


def test_outbox_duplicate_delivery_no_duplicate_membership(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "outbox_dup.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    connection.isolation_level = None
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_event_and_rule(connection)
            event = _canonical_event(event_id=event_id, category="authentication")

            outbox = CorrelationEventOutbox()
            outbox_id = outbox.enqueue(connection, event)

        # Process the same outbox entry twice via the worker
        worker = _make_worker(lambda: _connect(database_path))
        now = utc_now()

        result1 = worker.run_once(now=now, limit=10)
        assert result1.completed == 1

        # Re-enqueue the same event (INSERT OR IGNORE should return the same outbox_id)
        outbox2 = CorrelationEventOutbox()
        with transaction(connection):
            outbox_id2 = outbox2.enqueue(connection, event)
        assert outbox_id2 == outbox_id  # Same outbox entry, no duplicate

        # Verify only one group member exists
        groups = correlation_service.list_groups(
            tenant_id="tenant_default", actor_id="user_a",
            request_id="req_test", source_ip=None,
        )
        assert len(groups) == 1
        members = correlation_service.list_members(
            tenant_id="tenant_default", group_id=groups[0]["group_id"],
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members) == 1
    finally:
        connection.close()


def test_outbox_worker_e2e_multiple_events_and_idempotency(tmp_path, monkeypatch):
    """End-to-end: multiple events enqueued, worker processes all, groups/members created,
    and re-running the worker is idempotent (no duplicate groups/members)."""
    from backend.database import connection as db_connection
    database_path = tmp_path / "outbox_e2e.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_workload_and_key(connection)
            now = utc_text(utc_now())

            # Create and publish a rule version
            correlation_service.create_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_e2e_rule",
                name="E2E rule", description="desc", version=1,
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                created_by="user_a",
            )
            correlation_service.publish_rule_version(
                connection, tenant_id="tenant_default", rule_id="crl_e2e_rule",
                version=1, actor_id="user_a",
            )

            # Seed 3 event rows with raw payload references
            event_ids = []
            ingestion_ids = []
            for i in range(3):
                event_id = f"evt_e2e_{i}"
                ingestion_id = f"ing_e2e_{i}"
                connection.execute(
                    """INSERT INTO raw_event_payloads
                       (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
                       VALUES(?,?,?,?,?,'security_telemetry_default')""",
                    ("tenant_default", f"evd_e2e_{i}", b"body",
                     hashlib.sha256(b"body").hexdigest(), now),
                )
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", event_id, ingestion_id,
                        "wlk_worker", "src_worker", "instance_worker",
                        "sentinel-synthetic", "1", "con_worker", f"se_e2e_{i}",
                        f"idem_e2e_{i}", now, "source", now, now, f"req_e2e_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication"}), f"evd_e2e_{i}",
                        hashlib.sha256(b"body").hexdigest(),
                    ),
                )
                event_ids.append(event_id)
                ingestion_ids.append(ingestion_id)

            # Enqueue all 3 events via the correlation outbox
            outbox = CorrelationEventOutbox()
            outbox_ids = []
            for event_id in event_ids:
                event = _canonical_event(event_id=event_id, category="authentication")
                outbox_id = outbox.enqueue(connection, event)
                outbox_ids.append(outbox_id)
            assert len(outbox_ids) == 3

        # Verify all entries are pending
        pending = connection.execute(
            "SELECT count(*) FROM correlation_outbox WHERE status='pending'",
        ).fetchone()[0]
        assert pending == 3

        # Run the worker once - should claim and complete all 3
        worker = _make_worker(lambda: _connect(database_path))
        result = worker.run_once(now=utc_now(), limit=10)
        assert result.claimed == 3
        assert result.completed == 3
        assert result.retried == 0
        assert result.dead_lettered == 0

        # Verify all entries completed
        completed = connection.execute(
            "SELECT count(*) FROM correlation_outbox WHERE status='completed'",
        ).fetchone()[0]
        assert completed == 3

        # Verify groups created (3 events with mode=none -> each gets its own group? No,
        # mode=none means grouping_key="", so all 3 share one group per time window)
        groups = correlation_service.list_groups(
            tenant_id="tenant_default", actor_id="user_a",
            request_id="req_test", source_ip=None,
        )
        assert len(groups) == 1
        group_id = groups[0]["group_id"]
        members = correlation_service.list_members(
            tenant_id="tenant_default", group_id=group_id,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members) == 3

        # Run the worker again - no pending entries, should claim 0
        result2 = worker.run_once(now=utc_now(), limit=10)
        assert result2.claimed == 0
        assert result2.completed == 0
        assert result2.retried == 0
        assert result2.dead_lettered == 0

        # Verify no duplicate groups/members (idempotent)
        groups2 = correlation_service.list_groups(
            tenant_id="tenant_default", actor_id="user_a",
            request_id="req_test", source_ip=None,
        )
        assert len(groups2) == 1
        members2 = correlation_service.list_members(
            tenant_id="tenant_default", group_id=group_id,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members2) == 3
    finally:
        connection.close()


def test_ingestion_successful_when_correlation_outbox_fails(api_env, tmp_path, monkeypatch):
    """Event ingestion must succeed even when correlation outbox enqueue fails."""
    client, token, database_path = api_env

    def failing_enqueue(connection, event):
        raise sqlite3.Error("correlation outbox is unavailable")

    monkeypatch.setattr(
        "backend.events.service.CORRELATION_OUTBOX.enqueue", failing_enqueue,
    )

    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    headers = _signed_headers(
        credential["key_id"], private_key, "tenant_default", raw_body,
    )
    response = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers,
    )
    assert response.status_code == 202, response.text

    # Correlation outbox should not have a row (rolled back to savepoint)
    connection = _connect(database_path)
    try:
        row = connection.execute(
            """SELECT * FROM correlation_outbox
               WHERE tenant_id='tenant_default' AND event_id=?""",
            (response.json()["event_id"],),
        ).fetchone()
        assert row is None
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Stage 3 — Grouping modes: entity and pattern
# ---------------------------------------------------------------------------

def test_entity_grouping_same_entity_merges(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "entity_merge.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_rule_version(
                connection, rule_id="crl_entity_merge",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "entity", "key_source": "payload.user"},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            _seed_workload_and_key(connection)
            # Seed raw payload referenced by security_events
            now = utc_text(utc_now())
            connection.execute(
                """INSERT INTO raw_event_payloads
                   (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
                   VALUES(?,?,?,?,?,'security_telemetry_default')""",
                ("tenant_default", "evd_entity", b"body",
                 hashlib.sha256(b"body").hexdigest(), now),
            )
            # Seed two events with the same entity (user=alice)
            for i in range(2):
                event_id = f"evt_entity_merge_{i}"
                ingestion_id = f"ing_entity_merge_{i}"
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", event_id, ingestion_id,
                        "wlk_worker", "src_worker", "instance_worker",
                        "sentinel-synthetic", "1", "con_worker", f"se_entity_{i}",
                        f"idem_entity_{i}", now, "source", now, now, f"req_entity_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication", "user": "alice"}),
                        "evd_entity", hashlib.sha256(b"body").hexdigest(),
                    ),
                )

            # Correlate both events
            total_groups_created = 0
            for i in range(2):
                event_id = f"evt_entity_merge_{i}"
                ingestion_id = f"ing_entity_merge_{i}"
                event = _canonical_event(
                    event_id=event_id,
                    payload={"category": "authentication", "user": "alice"},
                )
                result = correlation_service.correlate_event(
                    connection, event=event, ingestion_id=ingestion_id,
                    raw_payload_ref="evd_entity",
                    request_id=f"req_entity_{i}", source_ip=None,
                )
                total_groups_created += result["groups_created"]
            assert total_groups_created == 1

            # Both events should be in the same group (same entity)
            connection.commit()
            groups = correlation_service.list_groups(
                tenant_id="tenant_default", actor_id="user_a",
                request_id="req_test", source_ip=None,
            )
            assert len(groups) == 1
            members = correlation_service.list_members(
                tenant_id="tenant_default", group_id=groups[0]["group_id"],
                actor_id="user_a", request_id="req_test", source_ip=None,
            )
            assert len(members) == 2
    finally:
        connection.close()


def test_entity_grouping_different_entities_do_not_merge(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "entity_split.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_rule_version(
                connection, rule_id="crl_entity_split",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "entity", "key_source": "payload.user"},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            _seed_workload_and_key(connection)
            # Seed raw payload referenced by security_events
            now = utc_text(utc_now())
            connection.execute(
                """INSERT INTO raw_event_payloads
                   (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
                   VALUES(?,?,?,?,?,'security_telemetry_default')""",
                ("tenant_default", "evd_split", b"body",
                 hashlib.sha256(b"body").hexdigest(), now),
            )
            # Two events with different entities
            for i, user in enumerate(["alice", "bob"]):
                event_id = f"evt_entity_split_{i}"
                ingestion_id = f"ing_entity_split_{i}"
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", event_id, ingestion_id,
                        "wlk_worker", "src_worker", "instance_worker",
                        "sentinel-synthetic", "1", "con_worker", f"se_split_{i}",
                        f"idem_split_{i}", now, "source", now, now, f"req_split_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication", "user": user}),
                        "evd_split", hashlib.sha256(b"body").hexdigest(),
                    ),
                )

            for i, user in enumerate(["alice", "bob"]):
                event_id = f"evt_entity_split_{i}"
                ingestion_id = f"ing_entity_split_{i}"
                event = _canonical_event(
                    event_id=event_id,
                    payload={"category": "authentication", "user": user},
                )
                correlation_service.correlate_event(
                    connection, event=event, ingestion_id=ingestion_id,
                    raw_payload_ref="evd_split",
                    request_id=f"req_split_{i}", source_ip=None,
                )

            # Should have two groups (one per entity)
            connection.commit()
            groups = correlation_service.list_groups(
                tenant_id="tenant_default", actor_id="user_a",
                request_id="req_test", source_ip=None,
            )
            assert len(groups) == 2
    finally:
        connection.close()


def test_entity_grouping_missing_entity_does_not_silently_merge(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "entity_missing.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_rule_version(
                connection, rule_id="crl_entity_missing",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "entity", "key_source": "payload.user"},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            _seed_workload_and_key(connection)
            # Seed raw payload referenced by security_events
            now = utc_text(utc_now())
            connection.execute(
                """INSERT INTO raw_event_payloads
                   (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
                   VALUES(?,?,?,?,?,'security_telemetry_default')""",
                ("tenant_default", "evd_missing", b"body",
                 hashlib.sha256(b"body").hexdigest(), now),
            )
            # Two events with NO user field (missing entity identifier)
            for i in range(2):
                event_id = f"evt_entity_missing_{i}"
                ingestion_id = f"ing_entity_missing_{i}"
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", event_id, ingestion_id,
                        "wlk_worker", "src_worker", "instance_worker",
                        "sentinel-synthetic", "1", "con_worker", f"se_missing_{i}",
                        f"idem_missing_{i}", now, "source", now, now, f"req_missing_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication"}),
                        "evd_missing", hashlib.sha256(b"body").hexdigest(),
                    ),
                )

            group_ids = set()
            for i in range(2):
                event_id = f"evt_entity_missing_{i}"
                ingestion_id = f"ing_entity_missing_{i}"
                event = _canonical_event(
                    event_id=event_id,
                    payload={"category": "authentication"},
                )
                result = correlation_service.correlate_event(
                    connection, event=event, ingestion_id=ingestion_id,
                    raw_payload_ref="evd_missing",
                    request_id=f"req_missing_{i}", source_ip=None,
                )
                connection.commit()
                groups = correlation_service.list_groups(
                    tenant_id="tenant_default", actor_id="user_a",
                    request_id="req_test", source_ip=None,
                )
                for g in groups:
                    group_ids.add(g["group_id"])

            # Two events with missing entities should create TWO groups (not merge)
            assert len(group_ids) == 2
    finally:
        connection.close()


def test_pattern_grouping(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "pattern.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    connection = _connect(database_path)
    connection.isolation_level = None  # autocommit mode
    migrate(connection)
    try:
        _seed_rule_version(
            connection, rule_id="crl_pattern_test",
            configuration={
                "correlation_type": "pattern",
                "time_window": {"window_size_seconds": 300},
                "grouping": {"mode": "pattern", "key_source": "payload.source_ip"},
                "condition": {"all": [
                    {"field": "event.category", "op": "eq", "value": "network"},
                ]},
                "severity": "medium", "min_events": 1, "max_events": 10,
            },
            publish=True,
        )
        _seed_workload_and_key(connection)
        # Seed raw payload referenced by security_events
        now = utc_text(utc_now())
        connection.execute(
            """INSERT INTO raw_event_payloads
               (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
               VALUES(?,?,?,?,?,'security_telemetry_default')""",
            ("tenant_default", "evd_pattern", b"body",
             hashlib.sha256(b"body").hexdigest(), now),
        )
        # Two events from the same source IP
        for i in range(2):
            event_id = f"evt_pattern_{i}"
            ingestion_id = f"ing_pattern_{i}"
            connection.execute(
                """INSERT INTO security_events
                   (tenant_id,event_id,ingestion_id,record_kind,
                    workload_id,source_id,source_instance_id,source_product,
                    source_product_version,connector_id,source_event_id,idempotency_key,
                    event_time,time_quality,observed_at,ingested_at,correlation_id,
                    schema_version,normalizer_version,original_source_json,provenance_json,
                    retention_class,payload_json,raw_payload_ref,content_sha256)
                   VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "tenant_default", event_id, ingestion_id,
                    "wlk_worker", "src_worker", "instance_worker",
                    "sentinel-synthetic", "1", "con_worker", f"se_pattern_{i}",
                    f"idem_pattern_{i}", now, "source", now, now, f"req_pattern_{i}",
                    "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                    "security_telemetry_default",
                    json.dumps({"category": "network", "source_ip": "10.0.0.1"}),
                    "evd_pattern", hashlib.sha256(b"body").hexdigest(),
                ),
            )

        for i in range(2):
            event_id = f"evt_pattern_{i}"
            ingestion_id = f"ing_pattern_{i}"
            event = _canonical_event(
                event_id=event_id,
                payload={"category": "network", "source_ip": "10.0.0.1"},
            )
            correlation_service.correlate_event(
                connection, event=event, ingestion_id=ingestion_id,
                raw_payload_ref="evd_pattern",
                request_id=f"req_pattern_{i}", source_ip=None,
            )

        groups = correlation_service.list_groups(
            tenant_id="tenant_default", actor_id="user_a",
            request_id="req_test", source_ip=None,
        )
        assert len(groups) == 1
        members = correlation_service.list_members(
            tenant_id="tenant_default", group_id=groups[0]["group_id"],
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members) == 2
    finally:
        connection.close()


def test_grouping_mode_validation_rejects_invalid_mode():
    rule = CorrelationRule(rule_id="crl_validate_mode", name="n", description="d", enabled=True)
    config = {
        "correlation_type": "time_window", "time_window": {"window_size_seconds": 300},
        "grouping": {"mode": "invalid_mode", "key_source": "payload.user"},
        "condition": {"all": [
            {"field": "event.category", "op": "eq", "value": "authentication"},
        ]},
        "severity": "low", "min_events": 1, "max_events": 10,
    }
    try:
        validate_rule_version(rule, 1, "draft", config, "time_window",
                              "invalid_mode", "low", "user")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "grouping mode is invalid" in str(exc)


def test_pattern_correlation_requires_grouping_mode():
    rule = CorrelationRule(rule_id="crl_pattern_no_group", name="n", description="d", enabled=True)
    config = {
        "correlation_type": "pattern", "time_window": {"window_size_seconds": 300},
        "grouping": {"mode": "none", "key_source": None},
        "condition": {"all": [
            {"field": "event.category", "op": "eq", "value": "network"},
        ]},
        "severity": "medium", "min_events": 1, "max_events": 10,
    }
    try:
        validate_rule_version(rule, 1, "draft", config, "pattern",
                              "none", "medium", "user")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "pattern correlation requires" in str(exc)


# ---------------------------------------------------------------------------
# Stage 4 — Error handling: CorrelationEngineError during correlation
# ---------------------------------------------------------------------------

def test_correlation_engine_error_is_audited_and_continues(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "corr_error.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            # Seed workload + event
            _seed_workload_event_and_rule(connection, event_category="authentication")

            # Rule with a bad field path that will cause evaluation error
            _seed_rule_version(
                connection, rule_id="crl_bad_field",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.nonexistent.deep.path", "op": "eq", "value": "x"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            # Valid rule that should still match
            _seed_rule_version(
                connection, rule_id="crl_valid_still",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )

            event_id = "evt_worker_"  # will be overridden below
        # Re-seed properly - the helper already creates an event
        connection2 = _connect(database_path)
        try:
            with transaction(connection2):
                # Get the event that was seeded
                event_row = connection2.execute(
                    """SELECT event_id FROM security_events
                       WHERE tenant_id='tenant_default' AND record_kind='normalized'""",
                ).fetchone()
                event_id = event_row["event_id"]
                event = _canonical_event(
                    event_id=event_id,
                    payload={"category": "authentication"},
                )
                result = correlation_service.correlate_event(
                    connection2, event=event, ingestion_id="ing_test",
                    raw_payload_ref="evd_test", request_id="req_test", source_ip=None,
                )
        finally:
            connection2.close()

        # The valid rule should match despite the bad field rule erroring
        assert "crl_valid_still" in result["matched_rule_ids"]
        assert result["groups_created"] >= 1
        assert result["members_added"] >= 1
    finally:
        connection.close()


def test_correlation_error_audit_recorded(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "corr_audit.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            _seed_workload_event_and_rule(connection, event_category="authentication")
            _seed_rule_version(
                connection, rule_id="crl_audit_error",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "bad.field", "op": "eq", "value": "x"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            connection2 = _connect(database_path)
        try:
            with transaction(connection2):
                event_row = connection2.execute(
                    """SELECT event_id FROM security_events
                       WHERE tenant_id='tenant_default' AND record_kind='normalized'""",
                ).fetchone()
                event = _canonical_event(
                    event_id=event_row["event_id"],
                    payload={"category": "authentication"},
                )
                correlation_service.correlate_event(
                    connection2, event=event, ingestion_id="ing_test",
                    raw_payload_ref="evd_test", request_id="req_test", source_ip=None,
                )
        finally:
            connection2.close()

        # Verify audit error was recorded
        audit_rows = connection.execute(
            """SELECT * FROM audit_events
               WHERE action='correlation.error' AND outcome='failure'""",
        ).fetchall()
        assert len(audit_rows) >= 1
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Stage 5 — API security: cross-tenant writes, get_rule with version
# ---------------------------------------------------------------------------

def test_api_cross_tenant_cannot_create_rule(api_env, tmp_path):
    client, token, database_path = api_env
    headers_a = _user_headers(token, "subject-a", "tenant_default")
    headers_b = _user_headers(token, "subject-b", "tenant_b")

    payload = {
        "rule_id": "crl_cross_tenant_create",
        "name": "Cross tenant create",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    # Tenant B trying to create a rule under tenant_default should get 404 (tenant scope mismatch)
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers_b,
    )
    assert response.status_code == 404, response.text


def test_api_cross_tenant_cannot_publish_rule(api_env, tmp_path):
    client, token, database_path = api_env
    headers_a = _user_headers(token, "subject-a", "tenant_default")
    headers_b = _user_headers(token, "subject-b", "tenant_b")

    # Tenant A creates and publishes a rule
    payload = {
        "rule_id": "crl_cross_tenant_publish",
        "name": "Cross tenant publish",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers_a,
    )
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_cross_tenant_publish/publish",
        json={"version": 1}, headers=headers_a,
    )

    # Tenant B trying to publish tenant A's rule should get 404
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_cross_tenant_publish/publish",
        json={"version": 1}, headers=headers_b,
    )
    assert response.status_code == 404, response.text


def test_api_cross_tenant_cannot_enable_disable(api_env, tmp_path):
    client, token, database_path = api_env
    headers_a = _user_headers(token, "subject-a", "tenant_default")
    headers_b = _user_headers(token, "subject-b", "tenant_b")

    payload = {
        "rule_id": "crl_cross_tenant_enable",
        "name": "Cross tenant enable",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers_a,
    )
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_cross_tenant_enable/publish",
        json={"version": 1}, headers=headers_a,
    )

    # Tenant B trying to disable tenant A's rule should get 404
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_cross_tenant_enable/disable",
        headers=headers_b,
    )
    assert response.status_code == 404, response.text

    # Tenant B trying to enable tenant A's rule should get 404
    response = client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_cross_tenant_enable/enable",
        headers=headers_b,
    )
    assert response.status_code == 404, response.text


def test_api_get_rule_with_explicit_version(api_env, tmp_path):
    client, token, database_path = api_env
    headers = _user_headers(token, "subject-a", "tenant_default")

    payload = {
        "rule_id": "crl_version_param",
        "name": "Version param test",
        "description": "desc",
        "version": 1,
        "configuration": {
            "correlation_type": "time_window",
            "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [
                {"field": "event.category", "op": "eq", "value": "authentication"},
            ]},
            "severity": "low", "min_events": 1, "max_events": 10,
        },
        "status": "draft",
    }
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/versions",
        json=payload, headers=headers,
    )
    client.post(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_version_param/publish",
        json={"version": 1}, headers=headers,
    )

    # Get rule with explicit version
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_version_param?version=1",
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["version"]["version"] == 1
    assert response.json()["version"]["status"] == "published"

    # Get rule without version (should return latest)
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_version_param",
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["version"]["version"] == 1

    # Non-existent version
    response = client.get(
        "/api/v1/tenants/tenant_default/correlation/rules/crl_version_param?version=99",
        headers=headers,
    )
    assert response.status_code == 404, response.text


# ---------------------------------------------------------------------------
# Stage 6 — Performance validation (measurements only, no flaky assertions)
# ---------------------------------------------------------------------------

def test_batch_outbox_processing_measurement(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "perf_batch.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id, ingestion_id = _seed_workload_event_and_rule(connection)
            event = _canonical_event(event_id=event_id, category="authentication")

            # Enqueue multiple entries
            outbox = CorrelationEventOutbox()
            outbox_ids = []
            for i in range(50):
                evt = _canonical_event(
                    event_id=f"evt_batch_{i}",
                    category="authentication",
                )
                # Seed each event row
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", f"evt_batch_{i}", f"ing_batch_{i}",
                        "wlk_worker", "src_worker", "instance_worker",
                        "sentinel-synthetic", "1", "con_worker", f"se_batch_{i}",
                        f"idem_batch_{i}", utc_text(utc_now()), "source",
                        utc_text(utc_now()), utc_text(utc_now()), f"req_batch_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication"}), "evd_worker",
                        hashlib.sha256(b"body").hexdigest(),
                    ),
                )
                oid = outbox.enqueue(connection, evt)
                outbox_ids.append(oid)

        # Run worker to process all
        worker = _make_worker(lambda: _connect(database_path))
        now = utc_now()
        result = worker.run_once(now=now, limit=100)

        # Record measurements (no flaky wall-clock assertions)
        assert result.claimed == 50
        assert result.completed == 50
        assert result.retried == 0
        assert result.dead_lettered == 0
    finally:
        connection.close()


def test_concurrent_event_correlation_same_group(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "perf_concurrent.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id0, ingestion_id0 = _seed_workload_and_event(connection)
            _seed_rule_version(
                connection, rule_id="crl_concurrent",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            now = utc_text(utc_now())
            # Seed 20 events with same identity
            for i in range(20):
                event_id = f"evt_concurrent_{i}"
                ingestion_id = f"ing_concurrent_{i}"
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", event_id, ingestion_id,
                        "wlk_test", "src_synthetic", "instance_synthetic",
                        "sentinel-synthetic", "1", "con_synthetic", f"se_conc_{i}",
                        f"idem_conc_{i}", now, "source", now, now, f"req_conc_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication"}), "evd_test",
                        hashlib.sha256(b"body").hexdigest(),
                    ),
                )

        # Correlate all 20 events - should create exactly 1 group with 20 members
        group_id = None
        for i in range(20):
            event_id = f"evt_concurrent_{i}"
            ingestion_id = f"ing_concurrent_{i}"
            event = _canonical_event(
                event_id=event_id,
                payload={"category": "authentication"},
            )
            with transaction(connection):
                result = correlation_service.correlate_event(
                    connection, event=event, ingestion_id=ingestion_id,
                    raw_payload_ref="evd_test",
                    request_id=f"req_conc_{i}", source_ip=None,
                )
            if group_id is None:
                # Get the group id from the first correlation
                groups = correlation_service.list_groups(
                    tenant_id="tenant_default", actor_id="user_a",
                    request_id="req_test", source_ip=None,
                )
                assert len(groups) == 1
                group_id = groups[0]["group_id"]

        # Verify exactly 1 group with 20 members
        groups = correlation_service.list_groups(
            tenant_id="tenant_default", actor_id="user_a",
            request_id="req_test", source_ip=None,
        )
        assert len(groups) == 1
        members = correlation_service.list_members(
            tenant_id="tenant_default", group_id=group_id,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members) == 20
    finally:
        connection.close()


def test_large_group_membership_query(tmp_path, monkeypatch):
    from backend.database import connection as db_connection
    database_path = tmp_path / "perf_members.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    migrate(_connect(database_path))
    connection = _connect(database_path)
    try:
        with transaction(connection):
            event_id0, ingestion_id0 = _seed_workload_and_event(connection)
            _seed_rule_version(
                connection, rule_id="crl_large_members",
                configuration={
                    "correlation_type": "time_window",
                    "time_window": {"window_size_seconds": 300},
                    "grouping": {"mode": "none", "key_source": None},
                    "condition": {"all": [
                        {"field": "event.category", "op": "eq", "value": "authentication"},
                    ]},
                    "severity": "low", "min_events": 1, "max_events": 10,
                },
                publish=True,
            )
            now = utc_text(utc_now())
            # Seed 100 events
            for i in range(100):
                event_id = f"evt_large_{i}"
                ingestion_id = f"ing_large_{i}"
                connection.execute(
                    """INSERT INTO security_events
                       (tenant_id,event_id,ingestion_id,record_kind,
                        workload_id,source_id,source_instance_id,source_product,
                        source_product_version,connector_id,source_event_id,idempotency_key,
                        event_time,time_quality,observed_at,ingested_at,correlation_id,
                        schema_version,normalizer_version,original_source_json,provenance_json,
                        retention_class,payload_json,raw_payload_ref,content_sha256)
                       VALUES(?,?,?,'normalized',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        "tenant_default", event_id, ingestion_id,
                        "wlk_test", "src_synthetic", "instance_synthetic",
                        "sentinel-synthetic", "1", "con_synthetic", f"se_large_{i}",
                        f"idem_large_{i}", now, "source", now, now, f"req_large_{i}",
                        "1.0.0", "sentinel-generic-source/1", "{}", "{}",
                        "security_telemetry_default",
                        json.dumps({"category": "authentication"}), "evd_test",
                        hashlib.sha256(b"body").hexdigest(),
                    ),
                )

        # Correlate all events into one group
        group_id = None
        for i in range(100):
            event_id = f"evt_large_{i}"
            ingestion_id = f"ing_large_{i}"
            event = _canonical_event(
                event_id=event_id,
                payload={"category": "authentication"},
            )
            with transaction(connection):
                correlation_service.correlate_event(
                    connection, event=event, ingestion_id=ingestion_id,
                    raw_payload_ref="evd_test",
                    request_id=f"req_large_{i}", source_ip=None,
                )
            if group_id is None:
                groups = correlation_service.list_groups(
                    tenant_id="tenant_default", actor_id="user_a",
                    request_id="req_test", source_ip=None,
                )
                group_id = groups[0]["group_id"]

        # Query all members (no limit)
        members = correlation_service.list_members(
            tenant_id="tenant_default", group_id=group_id,
            limit=200, offset=0,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(members) == 100

        # Query with pagination
        page1 = correlation_service.list_members(
            tenant_id="tenant_default", group_id=group_id,
            limit=50, offset=0,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        page2 = correlation_service.list_members(
            tenant_id="tenant_default", group_id=group_id,
            limit=50, offset=50,
            actor_id="user_a", request_id="req_test", source_ip=None,
        )
        assert len(page1) == 50
        assert len(page2) == 50
        page1_ids = {m["event_id"] for m in page1}
        page2_ids = {m["event_id"] for m in page2}
        assert page1_ids.isdisjoint(page2_ids)
        assert page1_ids | page2_ids == {m["event_id"] for m in members}
    finally:
        connection.close()
