"""Real Redpanda/OpenSearch checks, automatically enabled when services respond.

The named rpk producer/consumer shims adapt KafkaEventBus' client port to the
broker's bundled rpk CLI. They issue real commands against the configured
Redpanda broker; they do not emulate broker responses. OpenSearch uses httpx
over the configured real HTTP endpoint. Set SENTINEL_REAL_NATIVE_CLIENTS=1
for the PostgreSQL pipeline with configured native clients and a fresh broker.
No fake-client fallback is provided.
"""
import json
import hashlib
import os
import re
import shutil
import sqlite3
import subprocess
import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from pg_safety import require_disposable
from test_outbox import _new_event

from backend.database.connection import transaction
from backend.detections.service import process_detection_for_canonical_event
from backend.events import service as event_service
from backend.events.bus import EventMessage, partition_for_tenant
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.handoff import SQLiteEventOutbox
from backend.events.kafka_bus import (
    KafkaEventBus,
    SQLiteRetryStateStore,
    _message_from_json,
)
from backend.events.processing import EventProcessingBoundary
from backend.events.storage import EventQuery, OpenSearchEventArchive

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.redpanda, pytest.mark.opensearch]


def _run(command):
    return subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)


@pytest.fixture(scope="module", autouse=True)
def require_real_services():
    """Detect the configured services; skip only when they cannot be reached."""
    if os.environ.get("SENTINEL_REAL_NATIVE_CLIENTS") == "1":
        # The native pipeline establishes authenticated connections itself.
        return
    redpanda = os.environ.get("SENTINEL_REAL_REDPANDA_CONTAINER", "sentinel-batch9-redpanda")
    opensearch_url = os.environ.get("SENTINEL_REAL_OPENSEARCH_URL", "http://127.0.0.1:19200")
    podman = shutil.which("podman")
    if not podman:
        pytest.skip("REAL INFRA unavailable: podman executable is not installed")
    state = _run([podman, "inspect", "--format", "{{.State.Running}}", redpanda])
    if state.returncode or state.stdout.strip().lower() != "true":
        pytest.skip(f"REAL INFRA unavailable: Redpanda container {redpanda!r} is not running")
    version = _run([podman, "exec", redpanda, "redpanda", "--version"])
    if version.returncode:
        pytest.skip(f"REAL INFRA unavailable: cannot query Redpanda runtime ({version.stderr.strip()})")
    brokers = _run([podman, "exec", redpanda, "rpk", "cluster", "info",
                    "-X", "brokers=localhost:9092"])
    if brokers.returncode:
        pytest.skip(f"REAL INFRA unavailable: Redpanda Kafka API is not ready ({brokers.stderr.strip()})")
    cluster_match = re.search(r"(?m)^redpanda\.[\w-]+$", brokers.stdout)
    cluster_id = cluster_match.group(0) if cluster_match else "redpanda-cluster"
    topic_info = {}
    for topic in ("sentinel.security.events.v1", "sentinel.security.events.dlq.v1"):
        described = _run([podman, "exec", redpanda, "rpk", "topic", "describe", topic,
                          "-X", "brokers=localhost:9092"])
        match = re.search(r"(?m)^PARTITIONS\s+(\d+)\s*$", described.stdout)
        if described.returncode or not match:
            pytest.skip(f"REAL INFRA unavailable: required topic {topic!r} is missing or not ready")
        topic_info[topic] = int(match.group(1))
    if topic_info["sentinel.security.events.v1"] != 16 or topic_info["sentinel.security.events.dlq.v1"] != 16:
        pytest.skip(f"REAL INFRA configuration mismatch: expected 16 partitions, found {topic_info}")
    try:
        response = httpx.get(opensearch_url.rstrip("/") + "/", timeout=3)
        response.raise_for_status()
        opensearch = response.json()
        os_version = opensearch["version"]["number"]
        os_name = opensearch.get("name", "OpenSearch")
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        pytest.skip(f"REAL INFRA unavailable: OpenSearch endpoint {opensearch_url!r}: {exc}")
    print(f"REAL_INFRA REDPANDA identity=Redpanda cluster={cluster_id} "
          f"version={version.stdout.strip()} kafka_connectivity=pass topics={topic_info}")
    print(f"REAL_INFRA OPENSEARCH identity={os_name} version={os_version} endpoint={opensearch_url}")


@pytest.fixture(scope="module")
def real_postgres_backend():
    psycopg = pytest.importorskip("psycopg", reason="real PostgreSQL test requires psycopg")
    from test_postgres_infrastructure import _postgres_dsn

    from backend.database.postgres import PostgresBackend, PostgresConfig

    backend = PostgresBackend(PostgresConfig(dsn=_postgres_dsn()))
    try:
        connection = backend.connect()
    except psycopg.OperationalError as exc:
        pytest.skip(f"REAL INFRA unavailable: configured PostgreSQL connection failed: {type(exc).__name__}")
    try:
        version = connection.execute("SELECT version()").fetchone()[0]
        print(f"REAL_INFRA POSTGRESQL identity=PostgreSQL version={version}")
    finally:
        connection.close()
    return backend


class _RpkRecord:
    def __init__(self, topic, partition, offset, key, value):
        self._topic, self._partition, self._offset = topic, partition, offset
        self._key, self._value = key, value

    def error(self): return None
    def topic(self): return self._topic
    def partition(self): return self._partition
    def offset(self): return self._offset
    def key(self): return self._key
    def value(self): return self._value


class _RpkProducer:
    def __init__(self, container):
        self.container = container
        self.pending = []
        self.records = []

    def produce(self, topic, *, key, value, partition, on_delivery):
        self.pending.append((topic, key, value, partition, on_delivery))

    def flush(self, timeout):
        pending, self.pending = self.pending, []
        for topic, key, value, partition, callback in pending:
            command = ["podman", "exec", "-i", self.container, "rpk", "topic", "produce",
                      topic, "-k", key.decode(), "-p", str(partition), "-f", "%v\\n"]
            result = subprocess.run(command, input=value + b"\n", capture_output=True,
                                    timeout=20, check=False)
            if result.returncode:
                callback(RuntimeError(result.stderr.decode(errors="replace")), None)
                continue
            match = re.search(rb"Produced to partition (\d+) at offset (\d+)", result.stdout)
            if not match:
                callback(RuntimeError("rpk did not return a broker offset"), None)
                continue
            record = _RpkRecord(topic, int(match.group(1)), int(match.group(2)), key, value)
            self.records.append(record)
            callback(None, record)
        return 0


class _RpkConsumer:
    def __init__(self, container, topic, partition, offset):
        self.container, self.topic_name, self.partition_id = container, topic, partition
        self.offset_id = offset
        self.subscriptions = []
        self.commits = []
        self.seeks = []

    def subscribe(self, topics): self.subscriptions.append(topics)

    def poll(self, timeout):
        command = ["podman", "exec", self.container, "rpk", "topic", "consume",
                   self.topic_name, "-p", str(self.partition_id), "-o", str(self.offset_id),
                   "-n", "1", "-f", "%p\\t%o\\t%k\\t%v\\n"]
        result = subprocess.run(command, capture_output=True, timeout=20, check=False)
        if result.returncode or not result.stdout.strip():
            return None
        partition, offset, key, value = result.stdout.decode().rstrip("\n").split("\t", 3)
        return _RpkRecord(self.topic_name, int(partition), int(offset),
                          key.encode(), value.encode())

    def seek(self, partition):
        self.offset_id = partition.offset
        self.seeks.append(partition.offset)

    def commit(self, *, message, asynchronous):
        self.offset_id = message.offset() + 1
        self.commits.append(message.offset())


class _MissingDocument(Exception):
    status_code = 404


class _HttpIndices:
    def __init__(self, client): self.client = client

    def exists(self, *, index):
        response = self.client.http.get("/" + index)
        if response.status_code == 404: return False
        response.raise_for_status(); return True

    def create(self, *, index, body):
        response = self.client.http.put("/" + index, json={
            "settings": {"number_of_replicas": 0}, **body,
        })
        response.raise_for_status(); return response.json()


class _OpenSearchHttpClient:
    """Small HTTP transport wrapper for the adapter's OpenSearch client port."""

    def __init__(self, endpoint):
        self.http = httpx.Client(base_url=endpoint, timeout=15)
        self.indices = _HttpIndices(self)

    def index(self, *, index, id, body):
        response = self.http.put(f"/{index}/_doc/{id}", params={"refresh": "wait_for"},
                                 json=body)
        response.raise_for_status(); return response.json()

    def get(self, *, index, id):
        response = self.http.get(f"/{index}/_doc/{id}")
        if response.status_code == 404: raise _MissingDocument()
        response.raise_for_status(); return response.json()

    def search(self, *, index, body):
        response = self.http.post(f"/{index}/_search", json=body)
        response.raise_for_status(); return response.json()


def test_real_signed_outbox_redpanda_opensearch_detection_and_recovery(
        api_env, tmp_path, monkeypatch):
    if os.environ.get("SENTINEL_REAL_NATIVE_CLIENTS") == "1":
        pytest.skip("native-client mode uses the PostgreSQL pipeline")
    client, _, database_path = api_env
    redpanda = os.environ.get("SENTINEL_REAL_REDPANDA_CONTAINER", "sentinel-batch9-redpanda")
    opensearch_url = os.environ.get("SENTINEL_REAL_OPENSEARCH_URL", "http://127.0.0.1:19200")
    monkeypatch.setattr(event_service, "process_detection_for_canonical_event",
                        lambda *args, **kwargs: {"detection_status": "deferred_for_real_test"})
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202
    event_id = response.json()["event_id"]

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute(
            """SELECT o.*,e.ingestion_id FROM event_outbox o JOIN security_events e
               ON e.tenant_id=o.tenant_id AND e.event_id=o.event_id
               WHERE o.tenant_id='tenant_default' AND o.event_id=?
                 AND e.record_kind='normalized'""", (event_id,),
        ).fetchone()
        event = CanonicalSecurityEvent.model_validate_json(row["canonical_event_json"])
        with transaction(connection):
            entry = SQLiteEventOutbox().claim_batch(
                connection, worker_id="batch9-real", now=datetime.now(UTC), limit=1,
            )[0]
    finally:
        connection.close()

    producer = _RpkProducer(redpanda)
    partition = partition_for_tenant(event.tenant_id, 16)
    consumer = _RpkConsumer(redpanda, "sentinel.security.events.v1", partition, 0)
    message = EventMessage.from_canonical_event(
        event, outbox_id=entry.outbox_id, lease_token=entry.lease_token,
    )
    message = replace(message, correlation_id="batch9-correlation", trace_id="batch9-trace")
    bus = KafkaEventBus(producer=producer, consumer=consumer,
                        retry_state_store=SQLiteRetryStateStore(tmp_path / "kafka-retry.sqlite"))
    bus.publish(message)
    record = producer.records[-1]
    assert record.partition() == partition
    print(f"REAL_INFRA KAFKA topic={record.topic()} producer=podman-exec-rpk "
          f"partition={record.partition()} offset={record.offset()}")
    consumer.offset_id = record.offset()

    storage_client = _OpenSearchHttpClient(opensearch_url)
    archive = OpenSearchEventArchive(storage_client)
    archive.ensure_index()
    deliveries = []

    def handle(delivery):
        assert delivery.message.correlation_id == "batch9-correlation"
        assert delivery.message.trace_id == "batch9-trace"
        deliveries.append(delivery.attempt)
        if len(deliveries) == 1:
            raise RuntimeError("injected failure before database effects")
        canonical = CanonicalSecurityEvent.model_validate_json(json.dumps(delivery.message.payload))
        process_connection = sqlite3.connect(database_path)
        process_connection.row_factory = sqlite3.Row
        try:
            with transaction(process_connection):
                boundary = EventProcessingBoundary(
                    accept=lambda value: value,
                    normalize=lambda value: value,
                    detect=lambda value: process_detection_for_canonical_event(
                        process_connection, event=value, ingestion_id=row["ingestion_id"],
                        raw_payload_ref=value.evidence[0].evidence_id,
                        request_id="batch9-real-consumer", source_ip=None,
                    ),
                )
                processed, _ = boundary.process(canonical)
                current = SQLiteEventOutbox().get(
                    process_connection, tenant_id=processed.tenant_id,
                    outbox_id=entry.outbox_id,
                )
                if current.status == "leased":
                    assert SQLiteEventOutbox().complete(
                        process_connection, tenant_id=processed.tenant_id,
                        outbox_id=entry.outbox_id, lease_token=entry.lease_token,
                        completed_at=datetime.now(UTC),
                    )
                archive.write(processed.tenant_id, processed)
        finally:
            process_connection.close()

    try:
        assert bus.consume(handle, consumer_id="batch9-real", limit=1) == 0
        assert consumer.commits == [] and consumer.seeks == [record.offset()]
        # Recreate the bus adapter over the same broker offset and durable retry
        # store, simulating a consumer process restart before successful work.
        bus = KafkaEventBus(producer=producer, consumer=consumer,
                            retry_state_store=SQLiteRetryStateStore(tmp_path / "kafka-retry.sqlite"))
        assert bus.consume(handle, consumer_id="batch9-real", limit=1) == 1
        assert deliveries == [1, 2]
        assert consumer.commits == [record.offset()]
        print(f"REAL_INFRA KAFKA consumer=podman-exec-rpk retry_attempts={deliveries} committed_offset={record.offset()}")
        before_duplicate = sqlite3.connect(database_path).execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=?", (event.tenant_id,),
        ).fetchone()[0]
        assert before_duplicate >= 1

        # Redeliver the same broker record after completion. Detection's
        # tenant/rule/event uniqueness must keep alert state idempotent.
        consumer.seek(SimpleNamespace(topic=record.topic(), partition=record.partition(),
                                      offset=record.offset()))
        bus = KafkaEventBus(producer=producer, consumer=consumer,
                            retry_state_store=SQLiteRetryStateStore(tmp_path / "kafka-retry.sqlite"))
        assert bus.consume(handle, consumer_id="batch9-real", limit=1) == 1
        assert deliveries == [1, 2, 1]
        indexed = archive.retrieve(event.tenant_id, event.event_id)
        assert indexed["event_id"] == event.event_id
        assert indexed["evidence"][0]["evidence_id"] == event.evidence[0].evidence_id
        assert "raw_source_payload" not in indexed
        assert archive.retrieve("tenant_b", event.event_id) is None
        other_tenant_results = archive.search(EventQuery(tenant_id="tenant_b"))
        assert all(item["event_id"] != event.event_id for item in other_tenant_results)
        matching_results = archive.search(EventQuery(tenant_id=event.tenant_id,
                                                      source_id=event.source.source_id,
                                                      event_type=event.category))
        assert any(item["event_id"] == event.event_id for item in matching_results)
        print("REAL_INFRA OPENSEARCH index=sentinel-security-events-v1 indexing=pass "
              "retrieval=pass search=pass tenant_isolation=pass")

        verify = sqlite3.connect(database_path)
        try:
            assert verify.execute(
                "SELECT COUNT(*) FROM event_outbox WHERE tenant_id=? AND event_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0] == 1
            assert verify.execute(
                "SELECT status FROM event_outbox WHERE tenant_id=? AND event_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0] == "completed"
            assert verify.execute(
                "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=?",
                (event.tenant_id,),
            ).fetchone()[0] == before_duplicate
            assert verify.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id=? AND action='event.ingested'",
                (event.tenant_id,),
            ).fetchone()[0] == 1
            assert verify.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id=? AND action LIKE 'detection.%'",
                (event.tenant_id,),
            ).fetchone()[0] >= 1
        finally:
            verify.close()

        # Real same-partition ordering through the adapter and broker.
        order_messages = [EventMessage(
            tenant_id=event.tenant_id, payload={"event_id": f"batch9-order-{n}", "sequence": n},
            event_id=f"batch9-order-{n}", idempotency_key=f"batch9-order-{n}",
        ) for n in (1, 2)]
        order_bus = KafkaEventBus(producer=producer, consumer=consumer,
                                  retry_state_store=SQLiteRetryStateStore(tmp_path / "order-retry.sqlite"))
        for item in order_messages:
            order_bus.publish(item)
        order_records = producer.records[-2:]
        assert order_records[0].partition() == order_records[1].partition() == partition
        assert order_records[0].offset() < order_records[1].offset()
        order_consumer = _RpkConsumer(redpanda, order_records[0].topic(), partition,
                                      order_records[0].offset())
        order_bus = KafkaEventBus(producer=producer, consumer=order_consumer)
        ordered = []
        assert order_bus.consume(lambda delivery: ordered.append(delivery.message.payload["sequence"]),
                                 consumer_id="batch9-order", limit=2) == 2
        assert ordered == [1, 2]
        print(f"REAL_INFRA KAFKA ordering=pass topic={order_records[0].topic()} "
              f"partition={partition} offsets={[r.offset() for r in order_records]}")

        # A second real broker message exhausts a durable retry counter across
        # adapter reconstruction and is published to the real DLQ topic.
        failing = EventMessage("tenant_a", {"event_id": "batch9-real-dlq"},
                               event_id="batch9-real-dlq", idempotency_key="batch9-real-dlq",
                               correlation_id="dlq-correlation", trace_id="dlq-trace",
                               max_attempts=2)
        dlq_producer = _RpkProducer(redpanda)
        publisher = KafkaEventBus(producer=dlq_producer,
                                  consumer=_RpkConsumer(redpanda, "sentinel.security.events.v1", 12, 0))
        publisher.publish(failing)
        source_record = dlq_producer.records[-1]
        failure_consumer = _RpkConsumer(redpanda, source_record.topic(),
                                        source_record.partition(), source_record.offset())
        retry_path = tmp_path / "dlq-retry.sqlite"
        first_failure = KafkaEventBus(
            producer=dlq_producer, consumer=failure_consumer,
            retry_state_store=SQLiteRetryStateStore(retry_path),
        )
        fail_handler = lambda delivery: (_ for _ in ()).throw(RuntimeError("controlled failure"))
        assert first_failure.consume(fail_handler, limit=1) == 0
        second_failure = KafkaEventBus(
            producer=dlq_producer, consumer=failure_consumer,
            retry_state_store=SQLiteRetryStateStore(retry_path),
        )
        assert second_failure.consume(fail_handler, limit=1) == 1
        dlq_record = dlq_producer.records[-1]
        assert dlq_record.topic() == "sentinel.security.events.dlq.v1"
        dlq_consumer = _RpkConsumer(redpanda, dlq_record.topic(),
                                   dlq_record.partition(), dlq_record.offset())
        dlq_message = _message_from_json(dlq_consumer.poll(1).value())
        assert dlq_message.topic == "sentinel.security.events.dlq.v1"
        assert dlq_message.payload["attempts"] == 2
        assert dlq_message.correlation_id == "dlq-correlation"
        assert dlq_message.trace_id == "dlq-trace"
        print(f"REAL_INFRA KAFKA retry=pass dlq=pass dlq_topic={dlq_record.topic()} "
              f"attempts={dlq_message.payload['attempts']}")
        print("REAL_INFRA PIPELINE signed_event=pass canonical_event=pass outbox=completed "
              "detection_alert=pass audit=pass duplicate_handling=idempotent")
    finally:
        storage_client.http.close()


@pytest.mark.postgresql
def _seed_soc_reviewers(connection):
    """Provision distinct human actors through the standard identity tables."""
    connection.execute("INSERT INTO roles(id,tenant_id,name) VALUES('role_peer_admin','tenant_b','tenant_admin')")
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT 'role_peer_admin',permission_code FROM role_permissions
           WHERE role_id='role_default_tenant_admin'"""
    )
    for tenant_id, actor, role in (
        ("tenant_default", "soc-analyst", "role_default_security_analyst"),
        ("tenant_default", "soc-reviewer", "role_default_tenant_admin"),
        ("tenant_b", "soc-peer", "role_peer_admin"),
    ):
        provider_id = f"soc-provider-{tenant_id}"
        connection.execute(
            """INSERT INTO users(id,issuer,subject,email,status)
               VALUES(?,'https://issuer.test',?,?,'active')""",
            (actor, actor, f"{actor}@example.test"),
        )
        connection.execute(
            "INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')",
            (tenant_id, actor),
        )
        connection.execute(
            """INSERT INTO provider_connections
               (id,tenant_id,name,issuer,jwks_url,audience,status,approved_by,approved_at)
               VALUES(?,?,'Test OIDC','https://issuer.test','https://issuer.test/jwks',
                      'sentinel-api','active',?,CURRENT_TIMESTAMP)
               ON CONFLICT(id) DO NOTHING""",
            (provider_id, tenant_id, actor),
        )
        connection.execute(
            """INSERT INTO external_identities
               (id,tenant_id,provider_connection_id,subject,user_id,link_method)
               VALUES(?,?,?,?,?,'verified_flow')""",
            (actor, tenant_id, provider_id, actor, actor),
        )
        connection.execute(
            """INSERT INTO membership_role_grants
               (id,tenant_id,user_id,role_id,source_kind,source_key,granted_by)
               VALUES(?,?,?,?,'administrator',?,?)""",
            (actor, tenant_id, actor, role, actor, actor),
        )


def _verify_soc_decision(client, token, event):
    from test_api_security import auth

    analyst = auth(token("soc-analyst"))
    reviewer = auth(token("soc-reviewer"))
    peer = auth(token("soc-peer"), tenant="tenant_b")
    root = "/api/v1/tenants/tenant_default"
    peer_root = "/api/v1/tenants/tenant_b"

    def request(method, path, expected=200, *, headers=analyst, **kwargs):
        result = client.request(method, path, headers=headers, **kwargs)
        assert result.status_code == expected, result.text
        return result.json()

    alerts = request("GET", f"{root}/alerts")["alerts"]
    alert = next(item for item in alerts if item["evidence"]["event_id"] == event.event_id)
    alert_id = alert["alert_id"]
    alert_url = f"{root}/alerts/{alert_id}"
    alert = request("POST", f"{alert_url}/acknowledge", json={"reason": "Review synthetic alert"})
    finding_id = next(ref["finding_id"] for ref in alert["finding_refs"] if ref["relation_role"] == "primary")
    finding = request("GET", f"{root}/findings/{finding_id}")
    evidence_id = event.evidence[0].evidence_id
    assert event.event_id in {ref["id"] for ref in finding["evidence_refs"]}
    normalized = request("GET", f"{root}/events/{event.event_id}")
    assert normalized["raw_payload_ref"] == evidence_id

    draft = request("POST", f"{root}/cases", 201, json={"title": "Synthetic alert disposition"})
    case_id = draft["case_id"]
    case_url = f"{root}/cases/{case_id}"
    link = request("PUT", f"{case_url}/alerts/{alert_id}", json={"reason": "Source alert"})
    revision = draft["revision"]
    for status, reason in (("open", "Start review"), ("closed", "Synthetic activity confirmed")):
        case = request("POST", f"{case_url}/transitions",
                       json={"status": status, "revision": revision, "reason": reason})
        revision = case["revision"]
    request("POST", f"{alert_url}/resolve", json={"reason": "Disposition recorded in the case"})

    recommendations = f"{case_url}/recommendations"
    proposed = request("POST", recommendations, 201,
                       json={"recommendation": "Review the test account session policy"})
    # The reviewer starts from the tenant's case collection without identifiers
    # from the analyst's write responses.
    cases = request("GET", f"{root}/cases", headers=reviewer)
    review_case = next(item for item in cases if item["title"] == "Synthetic alert disposition")
    assert (review_case["case_id"], review_case["status"]) == (case_id, "closed")
    review_url = f"{root}/cases/{review_case['case_id']}"
    assert request("GET", f"{review_url}/alerts", headers=reviewer) == [link]
    pending, = request("GET", f"{review_url}/recommendations", headers=reviewer)
    assert pending == proposed and pending["approval"] is None
    approval_url = f"{review_url}/recommendations/{pending['recommendation_id']}/approval"
    decision = {"reason": "Reviewed disposition and source alert"}
    request("POST", approval_url, 403, json=decision)
    request("POST", approval_url.replace(root, peer_root), 404, headers=peer, json=decision)
    assert request("GET", f"{peer_root}/cases", headers=peer) == []
    request("GET", recommendations.replace(root, peer_root), 404, headers=peer)
    approval = request("POST", approval_url, 201, headers=reviewer, json=decision)
    assert approval["approved_by"] == "soc-reviewer"
    request("POST", approval_url, 409, headers=reviewer, json=decision)
    assert request("GET", recommendations, headers=reviewer) == [{**pending, "approval": approval}]
    protection = request("GET", f"{root}/events/retention/evidence/{evidence_id}/protection", headers=reviewer)
    assert "detection_alert" in protection["protection_reasons"]

    audit = request("GET", f"{root}/audit-events?limit=500", headers=reviewer)["events"]
    successful = {(row["action"], row["resource_id"], row["actor_id"])
                  for row in audit if row["outcome"] == "success"}
    assert ("event.read", event.event_id, "soc-analyst") in successful
    assert ("finding.read", finding_id, "soc-analyst") in successful
    assert ("alert.resolved", alert_id, "soc-analyst") in successful
    assert ("case.alert.linked", case_id, "soc-analyst") in successful
    closures = [row for row in audit if row["action"] == "case.transitioned"
                and row["resource_id"] == case_id and row["actor_id"] == "soc-analyst"]
    assert any("Synthetic activity confirmed" in row["reason"] for row in closures)
    recommendation_id = pending["recommendation_id"]
    assert ("response.recommended", recommendation_id, "soc-analyst") in successful
    approvals = [row for row in audit if row["action"] == "response.approved"
                 and row["resource_id"] == recommendation_id]
    assert len(approvals) == 1 and approvals[0]["actor_id"] == "soc-reviewer"
    assert approvals[0]["reason"] == decision["reason"]


def test_postgres_outbox_real_redpanda_detection_opensearch(
        real_postgres_backend, api_env, tmp_path, monkeypatch, request):
    """Exercise signed ingest through an independently approved analyst decision."""
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from backend.database import connection as db_connection
    from backend.database.migrations import migrate
    from backend.database.postgres import PostgresBackend, PostgresConfig
    from backend.database.tenant_context import create_tenant_context_assertion
    from backend.correlation.service import correlate_event
    from backend.events.bus import EVENTS_TOPIC
    from backend.events.handoff import SQLiteEventOutbox

    client, token, database_path = api_env
    native_clients = os.environ.get("SENTINEL_REAL_NATIVE_CLIENTS") == "1"
    assert db_connection.get_database_backend().name == "sqlite"
    redpanda = os.environ.get("SENTINEL_REAL_REDPANDA_CONTAINER", "sentinel-batch9-redpanda")
    opensearch_url = os.environ.get("SENTINEL_REAL_OPENSEARCH_URL", "http://127.0.0.1:19200")

    owner_dsn = require_disposable(os.environ.get("SENTINEL_REAL_POSTGRES_OWNER_DSN")) or make_conninfo(
        real_postgres_backend.config.dsn, user="sentinel_owner",
    )
    app_dsn = require_disposable(os.environ.get("SENTINEL_REAL_POSTGRES_APP_DSN")) or make_conninfo(
        real_postgres_backend.config.dsn, user="sentinel_app",
    )
    schema_name = "batch12_pipeline_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with real_postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION sentinel_owner").format(schema))

    def drop_test_schema():
        with real_postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))

    request.addfinalizer(drop_test_schema)
    search_path = f"-c search_path={schema_name},public"
    owner = PostgresBackend(PostgresConfig(dsn=make_conninfo(owner_dsn, options=search_path)))
    application_backend = PostgresBackend(PostgresConfig(dsn=make_conninfo(app_dsn, options=search_path)))
    connection = owner.connect()
    try:
        from backend.database.migrations import LATEST_SCHEMA_VERSION

        assert connection.execute("SELECT current_user").fetchone()[0] == "sentinel_owner"
        connection.commit()
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        with transaction(connection):
            connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Peer tenant','active')")
            connection.execute("""INSERT INTO tenant_context_keys(key_id,secret_hex)
                VALUES('pipeline-test-signer',?)""", ("31" * 32,))
            connection.execute("""INSERT INTO users(id,issuer,subject,email,status)
                VALUES('pipeline-operator','test','pipeline','pipeline@example.test','active')""")
            connection.execute("""INSERT INTO tenant_memberships(tenant_id,user_id,status)
                VALUES('tenant_default','pipeline-operator','active')""")
            _seed_soc_reviewers(connection)
    finally:
        connection.close()

    monkeypatch.setattr(db_connection, "_backend", application_backend)
    monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_KEY_ID", "pipeline-test-signer")
    monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "31" * 32)
    with application_backend.transaction() as anonymous:
        assert anonymous.execute("SELECT count(*) FROM event_workload_keys").fetchone()[0] == 0
        assert not anonymous.execute(
            "SELECT has_table_privilege(current_user,'workload_ingest_context','INSERT')",
        ).fetchone()[0]
    with pytest.raises(sqlite3.DatabaseError, match="unauthorized collector context"):
        with application_backend.transaction() as anonymous:
            anonymous.execute("SELECT sentinel_bind_collector_context(?,?,?,?,?,?,?,?)", (
                "tenant_default", "forged", "wlk_" + "1" * 32, "1" * 64,
                int(datetime.now(UTC).timestamp()) + 30, "1" * 32, "pipeline-test-signer", "1" * 64,
            ))
    assertion_token = db_connection.set_current_tenant_assertion(
        create_tenant_context_assertion("pipeline-operator", "tenant_default"),
    )
    request.addfinalizer(lambda: db_connection.reset_current_tenant(assertion_token))
    from test_correlation import _seed_rule_version

    with application_backend.transaction() as application:
        assert application.execute("SELECT current_user").fetchone()[0] == "sentinel_app"
        rule_id, _ = _seed_rule_version(application, publish=False, configuration={
            "correlation_type": "time_window", "time_window": {"window_size_seconds": 300},
            "grouping": {"mode": "none", "key_source": None},
            "condition": {"all": [{"field": "event.category", "op": "exists", "value": True}]},
            "severity": "low", "min_events": 1, "max_events": 10,
        })
        from backend.correlation.service import publish_rule_version

        publish_rule_version(application, tenant_id="tenant_default", rule_id=rule_id,
                             version=1, actor_id="pipeline-operator")
    def set_operator_context():
        db_connection.set_current_tenant_assertion(
            create_tenant_context_assertion("pipeline-operator", "tenant_default"),
        )

    def connect_operator():
        set_operator_context()
        return application_backend.connect()

    set_operator_context()
    response, body, signing_key, credential = _new_event(
        client, database_path, tmp_path, idempotency_key="batch12-postgres-redpanda",
        native_event={"format": "windows_event_log", "provider": "Microsoft-Windows-Security-Auditing",
                      "code": 4624},
    )
    assert response.status_code == 202, response.text
    assert response.json()["detection"]["detection_status"] == "processed", response.text
    event_id = response.json()["event_id"]
    from test_event_ingestion import _signed_headers

    route = "/api/v1/tenants/tenant_default/events"
    key_id = credential["key_id"]
    valid = _signed_headers(key_id, signing_key, "tenant_default", body)
    assert client.post(route, content=body, headers=valid).json()["duplicate"]
    assert client.post(route, content=body, headers=valid).status_code == 409
    invalid = _signed_headers(key_id, signing_key, "tenant_default", body)
    invalid["X-Sentinel-Signature"] = "00" * 64
    assert client.post(route, content=body, headers=invalid).status_code == 401
    unknown = _signed_headers("wlk_" + uuid.uuid4().hex, signing_key, "tenant_default", body)
    assert client.post(route, content=body, headers=unknown).status_code == 401
    cross_tenant = _signed_headers(key_id, signing_key, "tenant_b", body)
    assert client.post("/api/v1/tenants/tenant_b/events", content=body, headers=cross_tenant).status_code == 401
    assert client.post(route, content=body, headers={"Content-Type": "application/json"}).status_code == 401

    outbox = SQLiteEventOutbox()
    connection = connect_operator()
    try:
        row = connection.execute(
            """SELECT o.*,e.ingestion_id FROM event_outbox o JOIN security_events e
               ON e.tenant_id=o.tenant_id AND e.event_id=o.event_id
               WHERE o.tenant_id='tenant_default' AND o.event_id=?
                 AND e.record_kind='normalized'""",
            (event_id,),
        ).fetchone()
        assert row is not None
        event = CanonicalSecurityEvent.model_validate_json(row["canonical_event_json"])
        assert event.native_event.model_dump() == {
            "format": "windows_event_log", "provider": "microsoft-windows-security-auditing", "code": "4624",
        }
        evidence = connection.execute(
            "SELECT body,sha256 FROM raw_event_payloads WHERE tenant_id=? AND evidence_id=?",
            (event.tenant_id, event.evidence[0].evidence_id),
        ).fetchone()
        assert evidence["body"] == body
        assert evidence["sha256"] == hashlib.sha256(body).hexdigest()
        assert connection.execute("SELECT id FROM tenants WHERE id='tenant_b'").fetchone() is None
        assert connection.execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=? AND event_id=?",
            (event.tenant_id, event.event_id),
        ).fetchone()[0] >= 1
        connection.commit()
        set_operator_context()
        with transaction(connection):
            entries = outbox.claim_batch(
                connection, worker_id="batch12-real-pipeline",
                now=datetime.now(UTC) + timedelta(seconds=2), limit=1,
            )
        assert len(entries) == 1
        entry = entries[0]
        assert entry.status == "leased" and entry.lease_token
        assert entry.event_id == event.event_id
        assert "raw_source_payload" not in json.loads(entry.event_json)
    finally:
        connection.close()

    partition = partition_for_tenant(event.tenant_id, 16)
    producer = None if native_clients else _RpkProducer(redpanda)
    consumer = None if native_clients else _RpkConsumer(redpanda, EVENTS_TOPIC, partition, 0)
    message = EventMessage.from_canonical_event(
        event, outbox_id=entry.outbox_id, lease_token=entry.lease_token,
    )
    message = replace(message, correlation_id="batch12-correlation", trace_id="batch12-trace")
    retry_path = tmp_path / "batch12-postgres-retry.sqlite"
    def connect_bus():
        return KafkaEventBus(
            producer=producer, consumer=consumer, group_id=schema_name,
            retry_state_store=SQLiteRetryStateStore(retry_path),
        )

    active_consumers = []

    def close_native_consumer():
        if active_consumers:
            active_consumers.pop().close()

    bus = connect_bus()
    if native_clients:
        active_consumers.append(bus._consumer)
        request.addfinalizer(close_native_consumer)
        bus.ensure_topics()
    bus.publish(message)
    if not native_clients:
        record = producer.records[-1]
        assert record.topic() == EVENTS_TOPIC
        assert record.partition() == partition
        assert record.key() == message.partition_key.encode("utf-8")
        consumer.offset_id = record.offset()

    if native_clients:
        archive = OpenSearchEventArchive.from_environment(index_name=schema_name.replace("_", "-"),
                                                          analyst_fields=True)
        request.addfinalizer(archive.client.close)
    else:
        storage_client = _OpenSearchHttpClient(opensearch_url)
        archive = OpenSearchEventArchive(storage_client)
        request.addfinalizer(storage_client.http.close)
    archive.ensure_index()
    attempts = []
    delivery_ids = []
    inject_retry = [True]

    def process_delivery(delivery):
        assert delivery.message.tenant_id == event.tenant_id
        assert delivery.message.event_id == event.event_id
        assert delivery.message.outbox_id == entry.outbox_id
        assert delivery.message.lease_token == entry.lease_token
        assert delivery.message.correlation_id == "batch12-correlation"
        assert delivery.message.trace_id == "batch12-trace"
        assert delivery.partition == partition
        assert "raw_source_payload" not in delivery.message.payload
        attempts.append(delivery.attempt)
        delivery_ids.append(delivery.delivery_id)
        if inject_retry[0]:
            inject_retry[0] = False
            raise RuntimeError("controlled pre-effect retry")

        canonical = CanonicalSecurityEvent.model_validate_json(
            json.dumps(delivery.message.payload, separators=(",", ":")),
        )
        processing_connection = connect_operator()
        try:
            with transaction(processing_connection):
                boundary = EventProcessingBoundary(
                    accept=lambda value: value,
                    normalize=lambda value: value,
                    detect=lambda value: process_detection_for_canonical_event(
                        processing_connection, event=value, ingestion_id=row["ingestion_id"],
                        raw_payload_ref=value.evidence[0].evidence_id,
                        request_id=f"batch12:{delivery.delivery_id}", source_ip=None,
                    ),
                )
                processed, detection = boundary.process(canonical)
                assert processed.event_id == event.event_id
                assert detection["detection_status"] == "processed"
                correlate_event(
                    processing_connection, event=processed, ingestion_id=row["ingestion_id"],
                    raw_payload_ref=processed.evidence[0].evidence_id,
                    request_id=delivery.delivery_id, source_ip=None,
                )
                current = outbox.get(
                    processing_connection, tenant_id=event.tenant_id,
                    outbox_id=entry.outbox_id,
                )
                if current.status == "leased":
                    assert current.lease_token == entry.lease_token
                    assert outbox.complete(
                        processing_connection, tenant_id=event.tenant_id,
                        outbox_id=entry.outbox_id, lease_token=entry.lease_token,
                        completed_at=datetime.now(UTC),
                    )
                else:
                    assert current.status == "completed"
                archive.write(processed.tenant_id, processed)
        finally:
            processing_connection.close()

    def process_next_delivery():
        attempts_before = len(attempts)
        deadline = time.monotonic() + 25
        while True:
            count = bus.consume(process_delivery, consumer_id="batch12-postgres", limit=1)
            if not native_clients or len(attempts) != attempts_before:
                return count
            assert time.monotonic() < deadline, "timed out waiting for a real broker delivery"

    try:
        assert process_next_delivery() == 0
        if native_clients:
            # Leave the failed offset uncommitted and reconnect with the same group.
            close_native_consumer()
        else:
            assert consumer.commits == [] and consumer.seeks == [record.offset()]
        connection = connect_operator()
        try:
            assert outbox.get(
                connection, tenant_id=event.tenant_id, outbox_id=entry.outbox_id,
            ).status == "leased"
            assert connection.execute(
                "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=? AND event_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0] >= 1
        finally:
            connection.close()

        bus = connect_bus()
        if native_clients:
            active_consumers.append(bus._consumer)
        assert process_next_delivery() == 1
        assert attempts == [1, 2]
        assert delivery_ids[0] == delivery_ids[1]
        if not native_clients:
            assert consumer.commits == [record.offset()]

        connection = connect_operator()
        try:
            alert_count = connection.execute(
                "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=? AND event_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0]
            assert alert_count >= 1
            assert connection.execute(
                "SELECT COUNT(*) FROM correlation_group_members WHERE tenant_id=? AND event_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0] == 1
            assert connection.execute(
                "SELECT COUNT(*) FROM detection_alert_findings WHERE tenant_id=?",
                (event.tenant_id,),
            ).fetchone()[0] >= 1
            assert outbox.get(
                connection, tenant_id=event.tenant_id, outbox_id=entry.outbox_id,
            ).status == "completed"
            assert connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id=? AND action='event.ingested'",
                (event.tenant_id,),
            ).fetchone()[0] == 1
            assert connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id=? AND action='detection.evaluated' "
                "AND resource_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0] >= 1
            assert connection.execute(
                "SELECT COUNT(*) FROM event_outbox_history WHERE tenant_id=? AND outbox_id=?",
                (event.tenant_id, entry.outbox_id),
            ).fetchone()[0] == 3
        finally:
            connection.close()

        # Redeliver after completion; PostgreSQL uniqueness and OpenSearch document
        # identity must make the repeated processing idempotent.
        if native_clients:
            bus.publish(message)
            archive.client.indices.refresh(index=archive.index_name)
        else:
            consumer.seek(SimpleNamespace(
                topic=record.topic(), partition=record.partition(), offset=record.offset(),
            ))
            bus = connect_bus()
        assert process_next_delivery() == 1
        assert attempts == [1, 2, 1]
        if native_clients:
            archive.client.indices.refresh(index=archive.index_name)

        connection = connect_operator()
        try:
            assert connection.execute(
                "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=? AND event_id=?",
                (event.tenant_id, event.event_id),
            ).fetchone()[0] == alert_count
            assert connection.execute(
                "SELECT status FROM event_outbox WHERE tenant_id=? AND outbox_id=?",
                (event.tenant_id, entry.outbox_id),
            ).fetchone()[0] == "completed"
            assert connection.execute(
                "SELECT COUNT(*) FROM event_outbox_history WHERE tenant_id=? AND outbox_id=?",
                (event.tenant_id, entry.outbox_id),
            ).fetchone()[0] == 3
        finally:
            connection.close()

        indexed = archive.retrieve(event.tenant_id, event.event_id)
        assert indexed["event_id"] == event.event_id
        assert indexed["native_event"] == event.native_event.model_dump()
        if native_clients:
            result = archive.client.search(index=archive.index_name, body={"query": {"bool": {"filter": [
                {"term": {"tenant_id": event.tenant_id}},
                {"term": {"native_event.format": "windows_event_log"}},
                {"term": {"native_event.provider": "microsoft-windows-security-auditing"}},
                {"term": {"native_event.code": "4624"}},
            ]}}})
            assert [hit["_source"]["event_id"] for hit in result["hits"]["hits"]] == [event.event_id]
        assert indexed["evidence"][0]["evidence_id"] == event.evidence[0].evidence_id
        assert archive.retrieve("tenant_b", event.event_id) is None
        assert all(item["event_id"] != event.event_id
                   for item in archive.search(EventQuery(tenant_id="tenant_b")))
        assert any(item["event_id"] == event.event_id for item in archive.search(EventQuery(
            tenant_id=event.tenant_id, source_id=event.source.source_id,
            event_type=event.category,
        )))
        _verify_soc_decision(client, token, event)
        print("REAL_INFRA POSTGRES REDPANDA OPENSEARCH signed_ingest=pass canonical=pass "
              "outbox=completed detection=pass alert=pass audit=pass retry=pass "
              "duplicate=idempotent search_tenant_isolation=pass analyst_decision=approved")
    finally:
        if native_clients:
            archive.client.indices.delete(index=archive.index_name)
    from backend.events.workloads import revoke_workload_key

    set_operator_context()
    revoke_workload_key(tenant_id="tenant_default", key_id=key_id)
    revoked = _signed_headers(key_id, signing_key, "tenant_default", body)
    assert client.post(route, content=body, headers=revoked).status_code == 401


def test_native_search_projection_retry_and_tenant_isolation(tmp_path):
    if os.environ.get("SENTINEL_REAL_NATIVE_CLIENTS") != "1":
        pytest.skip("Search projection requires explicitly configured native clients")

    from contextlib import closing

    from backend.events.search_worker import project_batch
    from test_correlation import _canonical_event

    name = "batch12-pipeline-search-" + uuid.uuid4().hex
    event = _canonical_event()
    peer_event = _canonical_event(tenant_id="tenant_b", event_id=event.event_id)
    archive = OpenSearchEventArchive.from_environment(index_name=name)
    retry = SQLiteRetryStateStore(tmp_path / "search-retries.sqlite")
    seen = []

    class InterruptOnce:
        def write(self, tenant_id, item):
            seen.append((tenant_id, item.event_id))
            if len(seen) == 1:
                raise RuntimeError("controlled search interruption")
            return archive.write(tenant_id, item)

    def wait_for_batch(bus, sink, expected_calls, *, expected_completed):
        deadline = time.monotonic() + 25
        completed = 0
        while len(seen) < expected_calls:
            completed += project_batch(bus, sink, limit=1)
            assert time.monotonic() < deadline, "Search projection did not receive the expected deliveries"
        assert completed == expected_completed

    try:
        archive.ensure_index()
        with closing(KafkaEventBus(group_id=name, retry_state_store=retry)) as bus:
            bus.ensure_topics()
            bus.publish(EventMessage.from_canonical_event(event))
            wait_for_batch(bus, InterruptOnce(), 1, expected_completed=0)
            assert archive.retrieve(event.tenant_id, event.event_id) is None

        with closing(KafkaEventBus(group_id=name, retry_state_store=retry)) as bus:
            sink = InterruptOnce()
            wait_for_batch(bus, sink, 2, expected_completed=1)
            assert seen == [(event.tenant_id, event.event_id)] * 2
            assert archive.retrieve("tenant_b", event.event_id) is None
            bus.publish(EventMessage.from_canonical_event(peer_event))
            wait_for_batch(bus, sink, 3, expected_completed=1)
            bus.publish(EventMessage.from_canonical_event(event))
            wait_for_batch(bus, sink, 4, expected_completed=1)

        archive.client.indices.refresh(index=archive.index_name)
        assert archive.retrieve(event.tenant_id, event.event_id)["tenant_id"] == event.tenant_id
        assert archive.retrieve(peer_event.tenant_id, peer_event.event_id)["tenant_id"] == peer_event.tenant_id
        for tenant in (event.tenant_id, peer_event.tenant_id):
            results = archive.search(EventQuery(tenant_id=tenant))
            assert [(item["tenant_id"], item["event_id"]) for item in results] == [(tenant, event.event_id)]
    finally:
        try:
            archive.client.indices.delete(index=archive.index_name)
        finally:
            archive.client.close()


@pytest.mark.postgresql
def test_native_tenant_authorized_analyst_search(real_postgres_backend, api_env, tmp_path, monkeypatch, request):
    if os.environ.get("SENTINEL_REAL_NATIVE_CLIENTS") != "1":
        pytest.skip("Analyst search requires configured native clients and isolated OpenSearch operator access")
    from contextlib import closing
    import secrets

    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from backend.analyst_search import access
    from backend.database import connection as db
    from backend.database.migrations import migrate
    from backend.database.postgres import PostgresBackend, PostgresConfig
    from backend.events.canonical import ActorContext, Entity, NetworkContext
    from backend.events.native_identity import NativeEvent
    from backend.events.search_worker import project_batch
    from backend.events.storage import OPENSEARCH_EVENT_MAPPING
    from test_api_security import auth
    from test_correlation import _canonical_event

    client, token, _ = api_env
    schema_name = "analyst_search_" + uuid.uuid4().hex
    index = "batch12-pipeline-" + schema_name.replace("_", "-")
    schema = sql.Identifier(schema_name)
    with real_postgres_backend.transaction() as bootstrap:
        bootstrap.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION sentinel_owner").format(schema))

    def drop_schema():
        with real_postgres_backend.transaction() as bootstrap:
            bootstrap.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))

    request.addfinalizer(drop_schema)
    options = f"-c search_path={schema_name},public"
    owner = PostgresBackend(PostgresConfig(dsn=make_conninfo(require_disposable(os.environ["SENTINEL_REAL_POSTGRES_OWNER_DSN"]),
                                                             options=options)))
    app_db = PostgresBackend(PostgresConfig(dsn=make_conninfo(require_disposable(os.environ["SENTINEL_REAL_POSTGRES_APP_DSN"]),
                                                              options=options)))
    with closing(owner.connect()) as connection:
        migrate(connection)
        with transaction(connection):
            connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Peer tenant','active')")
            connection.execute("INSERT INTO tenant_context_keys(key_id,secret_hex) VALUES(?,?)",
                               ("search-test-signer", "31" * 32))
            _seed_soc_reviewers(connection)
    monkeypatch.setattr(db, "_backend", app_db)
    monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_KEY_ID", "search-test-signer")
    monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "31" * 32)

    archive = OpenSearchEventArchive.from_environment(index_name=index, analyst_fields=True)
    request.addfinalizer(archive.client.close)
    archive.client.indices.create(index=index, body={
        "settings": {"number_of_shards": 2, "number_of_replicas": 0},
        "mappings": OPENSEARCH_EVENT_MAPPING,
    })
    request.addfinalizer(lambda: archive.client.indices.delete(index=index))
    archive.ensure_index()

    with monkeypatch.context() as operator_env:
        operator_env.setenv("SENTINEL_OPENSEARCH_USERNAME", os.environ["SENTINEL_TEST_SEARCH_OPERATOR_USERNAME"])
        operator_env.setenv("SENTINEL_OPENSEARCH_PASSWORD", os.environ["SENTINEL_TEST_SEARCH_OPERATOR_PASSWORD"])
        operator_env.delenv("SENTINEL_OPENSEARCH_PASSWORD_FILE", raising=False)
        operator = OpenSearchEventArchive.from_environment(index_name=index).client
    request.addfinalizer(operator.close)
    credential_dir = tmp_path / "readers"
    credential_dir.mkdir(mode=0o700)
    tenants = ("tenant_default", "tenant_b")
    for tenant in tenants:
        role = access.reader_role(tenant)
        username = "search_" + uuid.uuid4().hex
        password = "Test!" + secrets.token_hex(24)
        endpoints = {kind: f"/_plugins/_security/api/{kind}/{name}" for kind, name in
                     (("roles", role), ("internalusers", username), ("rolesmapping", role))}
        for kind, payload in (
            ("roles", access.role_definition(tenant, index)),
            ("internalusers", {"password": password}),
            ("rolesmapping", {"users": [username]}),
        ):
            path = endpoints[kind]
            try:
                operator.transport.perform_request("GET", path)
            except Exception as exc:
                if getattr(exc, "status_code", None) != 404:
                    raise
            else:
                pytest.fail("Analyst search test requires unused reader accounts and roles")
            operator.transport.perform_request("PUT", path, body=payload)
            request.addfinalizer(lambda path=path: operator.transport.perform_request("DELETE", path))
        (credential_dir / (role + ".json")).write_text(json.dumps({"username": username, "password": password}))
    cursor_key = tmp_path / "cursor-key"
    cursor_key.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("SENTINEL_ANALYST_SEARCH_CREDENTIAL_DIR", str(credential_dir))
    monkeypatch.setenv("SENTINEL_ANALYST_SEARCH_CURSOR_KEY_FILE", str(cursor_key))
    monkeypatch.setenv("SENTINEL_ANALYST_SEARCH_INDEX", index)

    with monkeypatch.context() as readiness_env:
        readiness_env.setenv("SENTINEL_ANALYST_SEARCH_READINESS_TENANT", "tenant_default")
        ready = client.get('/health/ready')
        assert ready.status_code == 200 and ready.json()['search'] == 'ok'
        readiness_env.setenv("SENTINEL_ANALYST_SEARCH_INDEX", index + '-missing')
        assert client.get('/health/ready').status_code == 503
        readiness_env.setenv("SENTINEL_ANALYST_SEARCH_INDEX", index)
        readiness_env.setenv("SENTINEL_OPENSEARCH_URL", "https://127.0.0.1:1")
        assert client.get('/health/ready').status_code == 503
        assert client.get('/health/live').status_code == 200

    base = datetime(2100, 1, 1, tzinfo=UTC) + timedelta(days=int(schema_name[-8:], 16) % 30_000)
    baseline = _canonical_event(ingested_at=base, event_time=base).model_copy(update={
        "actor": ActorContext(identity="alice", identity_type="user"),
        "entities": [Entity(entity_type="host", entity_id="host-a", attributes={"hostname": "alpha.example"})],
        "network": NetworkContext(source_ip="192.0.2.11", destination_ip="2001:db8::2"),
        "summary": "Controlled authentication activity",
        "native_event": NativeEvent(format="windows_event_log", provider="microsoft-windows-sysmon", code="1"),
    })
    newer = _canonical_event(ingested_at=base + timedelta(minutes=1), event_time=base + timedelta(minutes=1),
                             category="network").model_copy(update={"actor": baseline.actor})
    peer_unique = _canonical_event(tenant_id="tenant_b", ingested_at=base)
    peer_equal = _canonical_event(tenant_id="tenant_b", event_id=baseline.event_id, ingested_at=base,
                                  event_time=base).model_copy(update={"actor": baseline.actor})
    inputs = (baseline, newer, peer_unique, peer_equal)

    with closing(KafkaEventBus(group_id=schema_name, retry_state_store=SQLiteRetryStateStore(tmp_path / "retry"))) as bus:
        bus.ensure_topics()
        for event in inputs:
            bus.publish(EventMessage.from_canonical_event(event))
        deadline = time.monotonic() + 25
        while not all(archive.retrieve(item.tenant_id, item.event_id) for item in inputs):
            project_batch(bus, archive, limit=10)
            assert time.monotonic() < deadline
    archive.client.indices.refresh(index=index)

    # Prove OpenSearch itself restricts the identity, independently of our query planner.
    reader, _ = access.open_reader("tenant_default")
    with closing(reader):
        unrestricted = reader.search(index=index, body={"query": {"match_all": {}}, "size": 100})
        assert unrestricted["hits"]["hits"]
        assert {hit["_source"]["tenant_id"] for hit in unrestricted["hits"]["hits"]} == {"tenant_default"}
        assert all("canonical_payload" not in hit["_source"] for hit in unrestricted["hits"]["hits"])
        assert all("native_event" not in hit["_source"] for hit in unrestricted["hits"]["hits"])
        assert archive.retrieve(baseline.tenant_id, baseline.event_id)["native_event"]["code"] == "1"
        hidden = reader.search(index=index, body={"query": {"term": {"event_id": peer_unique.event_id}}})
        assert hidden["hits"]["total"]["value"] == 0

    own = "/api/v1/tenants/tenant_default/search/events"
    peer = own.replace("tenant_default", "tenant_b")
    analyst = {**auth(token("soc-analyst")), "X-Request-ID": "m3-real-analyst-search"}
    other = auth(token("soc-peer"), tenant="tenant_b")
    interval = {"start": base.isoformat(), "end": (base + timedelta(minutes=2)).isoformat()}
    projection = ["event_id", "actor.identity", "host.hostname", "network.source_ip", "summary"]
    plan = {**interval, "limit": 1, "sort": "ingested_at", "fields": projection}
    first = client.post(own, headers=analyst, json=plan)
    assert first.status_code == 200, first.text
    assert first.json()["events"][0]["event_id"] == newer.event_id
    assert first.json()["total"]["value"] == 2
    cursor = first.json()["next_cursor"]
    assert cursor
    second = client.post(own, headers=analyst, json={**plan, "cursor": cursor})
    assert second.status_code == 200 and second.json()["events"][0]["event_id"] == baseline.event_id
    assert second.json()["next_cursor"] is None
    assert client.post(peer, headers=other, json={**plan, "cursor": cursor}).status_code == 422
    assert client.post(own, headers=auth(token("soc-reviewer")), json={**plan, "cursor": cursor}).status_code == 422
    assert client.post(own, headers=analyst, json={**plan, "direction": "asc", "cursor": cursor}).status_code == 422

    for field, value in (("event_id", baseline.event_id), ("actor.identity", "alice"),
                         ("host.hostname", "ALPHA.EXAMPLE"), ("network.source_ip", "192.0.2.11"),
                         ("network.destination_ip", "2001:db8::2")):
        found = client.post(own, headers=analyst, json={**interval, "fields": projection,
                            "text": "Controlled authentication", "filters": [{"field": field, "op": "eq", "value": value}]})
        assert found.status_code == 200, found.text
        assert found.json()["events"] == [{
            "event_id": baseline.event_id, "actor.identity": "alice", "host.hostname": ["alpha.example"],
            "network.source_ip": "192.0.2.11", "summary": "Controlled authentication activity",
        }]
    assert client.post(own, headers=analyst, json={**interval, "end": newer.ingested_at.isoformat()}).json()["count"] == 1
    assert client.post(own, headers=analyst, json={
        **interval, "time_field": "event_time", "end": newer.event_time.isoformat(),
        "filters": [{"field": "event_type", "op": "eq", "value": "authentication"},
                    {"field": "outcome", "op": "eq", "value": "success"}],
    }).json()["count"] == 1
    for predicate in ({"field": "tenant_id", "op": "eq", "value": "tenant_b"},
                      {"field": "event_id", "op": "wildcard", "value": "*"}):
        assert client.post(own, headers=analyst, json={**interval, "filters": [predicate]}).status_code == 422
    assert client.post(own, json=interval).status_code == 401
    assert client.post(peer, headers=analyst, json=interval).status_code == 404
    assert client.get(f"{own}/{peer_unique.event_id}", headers=analyst).status_code == 404
    assert client.get(f"{own}/{baseline.event_id}", headers=analyst).json()["actor.identity"] == "alice"
    peer_detail = client.get(f"{peer}/{baseline.event_id}", headers=other).json()
    assert peer_detail["actor.identity"] == "alice" and "host.hostname" not in peer_detail
    from backend.analyst_search import api as search_api

    monkeypatch.setattr(search_api, "utc_now", lambda: base + timedelta(minutes=2))
    sentiql_url = f"{own}/sentiql"
    sentiql_query = ("SecurityEvents | where Timestamp >= ago(2m)"
                     " | project Timestamp, EventID, Username | sort by Timestamp desc | take 2")
    args = {"query": sentiql_query, "page_size": 1}
    first_ql = client.post(sentiql_url, headers=analyst, json=args)
    structured = client.post(own, headers=analyst, json={
        **interval, "time_field": "event_time", "sort": "event_time", "result_cap": 2,
        "limit": 1, "fields": ["event_time", "event_id", "actor.identity"],
    })
    assert first_ql.status_code == structured.status_code == 200, first_ql.text
    first_page = first_ql.json()
    assert {key: first_page[key] for key in ("events", "count", "total")} == {
        key: structured.json()[key] for key in ("events", "count", "total")
    }
    continuation = {**args, "cursor": first_page["next_cursor"], "reference_time": first_page["reference_time"]}
    assert continuation["cursor"]
    page_two = client.post(sentiql_url, headers=analyst, json=continuation)
    assert page_two.status_code == 200, page_two.text
    assert page_two.json()["events"][0]["event_id"] == baseline.event_id
    assert page_two.json()["next_cursor"] is None
    assert client.post(f"{peer}/sentiql", headers=other, json=continuation).status_code == 422
    assert client.post(sentiql_url, headers=analyst, json={
        **continuation, "reference_time": (base + timedelta(minutes=3)).isoformat(),
    }).status_code == 422
    assert client.post(sentiql_url, headers=analyst, json={
        **continuation, "query": sentiql_query.replace("take 2", "take 1"),
    }).status_code == 422
    one = client.post(sentiql_url, headers=analyst, json={
        **args, "query": sentiql_query.replace("take 2", "take 1"),
    })
    assert one.status_code == 200 and one.json()["next_cursor"] is None
    assert one.json()["count"] == 1 and one.json()["result_limit_reached"]
    strict = client.post(sentiql_url, headers=analyst, json={
        **args, "query": sentiql_query.replace("Timestamp >=", "Timestamp >"),
    })
    assert strict.status_code == 200 and strict.json()["total"]["value"] == 1
    assert strict.json()["events"][0]["event_id"] == newer.event_id
    assert client.post(own, headers=analyst, json={
        **interval, "time_field": "event_time", "sort": "event_time", "result_cap": 2,
        "limit": 1, "fields": ["event_time", "event_id", "actor.identity"], "cursor": continuation["cursor"],
    }).status_code == 422
    for suffix in (' | where tenant_id == "tenant_b"', " | project canonical_payload"):
        invalid = client.post(sentiql_url, headers=analyst, json={
            **args, "query": "SecurityEvents | where Timestamp >= ago(2m)" + suffix,
        })
        assert invalid.status_code == 422 and "line 1" in invalid.json()["detail"]
    for field in ("EventCode", "native_event.code", "native_event.provider"):
        assert client.post(sentiql_url, headers=analyst, json={
            "query": f'SecurityEvents | where Timestamp >= ago(2m) | where {field} == "1"',
        }).status_code == 422
    assert client.post(sentiql_url, headers=analyst, json={**args, "tenant_id": "tenant_b"}).status_code == 422
    assert client.post(sentiql_url, json=args).status_code == 401

    aggregate = "SecurityEvents | where IngestedAt >= ago(2m)"

    def analytics(suffix, *, endpoint=sentiql_url, headers=analyst, **extra):
        return client.post(endpoint, headers=headers, json={"query": aggregate + suffix, **extra})

    counted = analytics(" | count")
    assert counted.status_code == 200, counted.text
    assert counted.json()["rows"] == [{"Count": 2}]
    grouped = analytics(" | summarize TotalEvents = count() by Username | where TotalEvents > 1")
    assert grouped.status_code == 200, grouped.text
    assert grouped.json()["rows"] == [{"Username": "alice", "TotalEvents": 2}]
    assert grouped.json()["count_exact"] and grouped.json()["execution"]["complete"]
    peer_grouped = analytics(" | summarize count() by Username", endpoint=f"{peer}/sentiql", headers=other)
    assert peer_grouped.status_code == 200, peer_grouped.text
    assert peer_grouped.json()["rows"] == [{"Username": "alice", "Count": 1}, {"Username": None, "Count": 1}]
    multi = analytics(" | summarize TotalEvents = count() by Username, Category | sort by Category desc | take 1")
    assert multi.status_code == 200, multi.text
    assert multi.json()["rows"] == [{"Username": "alice", "Category": "network", "TotalEvents": 1}]
    assert multi.json()["rows_truncated"] and multi.json()["matching_rows"] == 2
    assert multi.json()["next_cursor"] is None
    assert analytics(' | where EventID == "absent" | count').json()["rows"] == [{"Count": 0}]
    assert analytics(' | where EventID == "absent" | summarize count() by Username').json()["rows"] == []
    assert analytics(" | summarize count() by canonical_payload").status_code == 422
    assert analytics(" | summarize count() by tenant_id").status_code == 422
    assert analytics(" | summarize count() by Summary").status_code == 422
    assert analytics(" | count", page_size=1).status_code == 422
    assert analytics(" | summarize count() by Username", cursor=continuation["cursor"],
                     reference_time=continuation["reference_time"]).status_code == 422
    with monkeypatch.context() as bounded:
        bounded.setenv("SENTINEL_AGG_BUCKETS", "1")
        capped = analytics(" | summarize count() by Username, Category | take 1")
        assert capped.status_code == 422 and "bucket limit" in capped.json()["detail"]

    # These exact instants straddle midnight in Kolkata and both New York
    # spring-forward day boundaries. The peer shares the boundary timestamp.
    time_points = (
        "2025-03-08T18:29:59Z", "2025-03-08T18:30:00Z", "2025-03-09T04:59:59Z",
        "2025-03-09T05:00:00Z", "2025-03-09T07:00:00Z", "2025-03-10T03:59:59Z",
        "2025-03-10T04:00:00Z",
    )
    for tenant, dates in ((tenants[0], time_points), (tenants[1], time_points[3:4])):
        for date in dates:
            instant = datetime.fromisoformat(date)
            archive.write(tenant, _canonical_event(tenant_id=tenant, event_time=instant, ingested_at=instant))
    archive.client.indices.refresh(index=index)
    time_window = ('SecurityEvents | where Timestamp >= "2025-03-08T00:00:00Z"'
                   ' | where Timestamp < "2025-03-11T00:00:00Z"')
    time_analyst = {**analyst, "X-Request-ID": "m3-real-time-aggregation"}

    def time_query(expression, *, endpoint=sentiql_url, headers=time_analyst, filters="", tail=""):
        return client.post(endpoint, headers=headers, json={
            "query": f"{time_window}{filters} | summarize count() by {expression}{tail}",
        })

    expected_bins = {
        "bin(Timestamp, 1h)": [
            ("08T18", "00", 2), ("09T04", "00", 1), ("09T05", "00", 1), ("09T07", "00", 1),
            ("10T03", "00", 1), ("10T04", "00", 1),
        ],
        "bin(Timestamp, 1d)": [("08T00", "00", 2), ("09T00", "00", 3), ("10T00", "00", 2)],
        "calendar_bin(Timestamp, day)": [("08T00", "00", 2), ("09T00", "00", 3), ("10T00", "00", 2)],
        'calendar_bin(Timestamp, day, "Asia/Kolkata")': [
            ("07T18", "30", 1), ("08T18", "30", 4), ("09T18", "30", 2),
        ],
        'calendar_bin(Timestamp, day, "America/New_York")': [
            ("08T05", "00", 3), ("09T05", "00", 3), ("10T04", "00", 1),
        ],
        "calendar_bin(Timestamp, month)": [("01T00", "00", 7)],
    }
    for expression, expected in expected_bins.items():
        binned = time_query(expression)
        assert binned.status_code == 200, (expression, binned.text)
        assert binned.json()["rows"] == [
            {"Timestamp": f"2025-03-{day_hour}:{minute}:00.000+00:00", "Count": count}
            for day_hour, minute, count in expected
        ]
        assert binned.json()["count_exact"] and not binned.json()["rows_truncated"]
    combined = time_query("bin(Timestamp, 1d), Username", tail=" | sort by Timestamp desc | take 1")
    assert combined.status_code == 200, combined.text
    assert combined.json()["rows"] == [{"Timestamp": "2025-03-10T00:00:00.000+00:00",
                                       "Username": None, "Count": 2}]
    assert combined.json()["rows_truncated"]
    peer_bins = time_query("bin(Timestamp, 1h)", endpoint=f"{peer}/sentiql", headers=other)
    assert peer_bins.status_code == 200
    assert peer_bins.json()["rows"] == [{"Timestamp": "2025-03-09T05:00:00.000+00:00", "Count": 1}]
    assert time_query("bin(Timestamp, 1h)", filters=' | where EventID == "absent"').json()["rows"] == []
    assert time_query("bin(canonical_payload, 1h)").status_code == 422
    assert time_query('calendar_bin(Timestamp, day, "Mars/Olympus")').status_code == 422
    assert time_query("bin(Timestamp, 0h)").status_code == 422
    with monkeypatch.context() as bounded:
        bounded.setenv("SENTINEL_AGG_BUCKETS", "2")
        capped = time_query("bin(Timestamp, 1h)", tail=" | take 1")
        assert capped.status_code == 422 and "bucket limit" in capped.json()["detail"]

    with monkeypatch.context() as outage:
        outage.setenv("SENTINEL_OPENSEARCH_URL", "https://127.0.0.1:1")
        response = client.post(own, headers=analyst, json=interval)
        assert response.status_code == 503 and response.headers["Retry-After"]
        assert response.json() == {"detail": "Analyst search unavailable"}
        assert client.post(sentiql_url, headers=analyst, json=args).status_code == 503
        assert analytics(" | count").status_code == 503
        assert time_query("bin(Timestamp, 1h)").status_code == 503

    with real_postgres_backend.transaction() as admin:
        rows = admin.execute(sql.SQL(
            "SELECT action,actor_id,outcome,reason,request_id FROM {}.audit_events WHERE request_id IN (%s,%s) "
            "AND action IN ('event.search.query','event.search.sentiql')"
        ).format(schema), ("m3-real-analyst-search", "m3-real-time-aggregation")).fetchall()
    for action in ("event.search.query", "event.search.sentiql"):
        assert {"success", "failure", "denied"} <= {row["outcome"] for row in rows if row["action"] == action}
    assert {"success", "failure", "denied"} <= {
        row["outcome"] for row in rows if "mode=aggregation" in row["reason"]
    }
    assert {"success", "failure", "denied"} <= {
        row["outcome"] for row in rows if row["request_id"] == "m3-real-time-aggregation"
        and row["action"] == "event.search.sentiql" and "mode=aggregation" in row["reason"]
    }
    assert all(row["actor_id"] == "soc-analyst" and row["reason"].startswith("elapsed_us=")
               and "alice" not in row["reason"] for row in rows)
