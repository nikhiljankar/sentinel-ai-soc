import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from test_canonical_events import valid_event
from test_outbox import _new_event

from backend.database.connection import build_database_backend, transaction
from backend.database.postgres import (
    PostgresBackend,
    PostgresConfig,
    _adapt_parameter,
    _HybridRow,
    _postgres_sql,
    _replace_qmark_parameters,
    _translate_trigger,
)
from backend.detections.service import process_detection_for_canonical_event
from backend.events import service as event_service
from backend.events.bus import (
    EVENTS_DLQ_TOPIC,
    EVENTS_TOPIC,
    EventMessage,
    partition_for_tenant,
)
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.handoff import SQLiteEventOutbox
from backend.events.kafka_bus import KafkaEventBus, SQLiteRetryStateStore
from backend.events.processing import EventProcessingBoundary
from backend.events.storage import (
    OPENSEARCH_EVENT_MAPPING,
    OPENSEARCH_INDEX_NAME,
    EventQuery,
    OpenSearchEventArchive,
)


class FakeOpenSearch:
    def __init__(self):
        self.documents = {}
        self.last_query = None
        self.indices = SimpleNamespace(exists=lambda **kwargs: False,
                                       create=lambda **kwargs: setattr(self, "mapping", kwargs))

    def index(self, *, index, id, body):
        self.documents[id] = {"_index": index, "_source": body}

    def get(self, *, index, id):
        return self.documents[id]

    def search(self, *, index, body):
        self.last_query = body["query"]
        return {"hits": {"hits": [
            {"_source": value["_source"]} for value in self.documents.values()
        ]}}


def test_opensearch_document_storage_and_tenant_scoped_search():
    client = FakeOpenSearch()
    archive = OpenSearchEventArchive(client)
    archive.ensure_index()
    assert client.mapping == {"index": OPENSEARCH_INDEX_NAME, "body": {"mappings": OPENSEARCH_EVENT_MAPPING}}
    event = valid_event(network={"source_ip": "192.0.2.4", "destination_ip": "198.51.100.2"},
                        process={"pid": 7, "name": "agent"},
                        mitre={"technique_ids": ["T1059"]}, evidence=[{"evidence_id": "evd_1"}],
                        raw_source_payload={"large": "must stay in evidence store"})
    assert archive.write("tenant_a", event) == event.event_id
    document = next(iter(client.documents.values()))["_source"]
    assert document["event_type"] == "authentication"
    assert document["network"]["source_ip"] == "192.0.2.4"
    assert document["mitre_attack"]["technique_ids"] == ["T1059"]
    assert document["evidence_refs"] == [{"evidence_id": "evd_1", "relation": "supports"}]
    assert "raw_source_payload" not in json.dumps(document)
    assert archive.retrieve("tenant_a", event.event_id)["event_id"] == event.event_id
    # A hostile/misconfigured backend result from another tenant is filtered too.
    client.documents["cross-tenant"] = {"_source": {"tenant_id": "tenant_b",
        "canonical_payload": {"event_id": "secret"}}}
    results = archive.search(EventQuery(tenant_id="tenant_a", source_id="src_a"))
    assert [item["event_id"] for item in results] == [event.event_id]
    assert {"term": {"tenant_id": "tenant_a"}} in client.last_query["bool"]["filter"]
    assert archive.index_name == OPENSEARCH_INDEX_NAME
    assert OPENSEARCH_EVENT_MAPPING["properties"]["tenant_id"]["type"] == "keyword"
    hash_mapping = OPENSEARCH_EVENT_MAPPING["properties"]["file"]["properties"]["hashes"]
    assert hash_mapping["properties"]["sha256"]["type"] == "keyword"


class FakeProducer:
    def __init__(self):
        self.records = []

    def produce(self, topic, *, key, value, partition, on_delivery):
        self.records.append((topic, key, value, partition))
        self._callback = on_delivery

    def flush(self, timeout):
        self._callback(None, object())
        return 0


class FakeRecord:
    def __init__(self, message, *, offset=0):
        self._value = json.dumps({**message.__dict__,
            "published_at": message.published_at.isoformat()}, default=str).encode()
        self._offset = offset
        self._partition = partition_for_tenant(message.tenant_id, 16)

    def error(self): return None
    def value(self): return self._value
    def topic(self): return EVENTS_TOPIC
    def partition(self): return self._partition
    def offset(self): return self._offset


class RawFakeRecord(FakeRecord):
    def __init__(self, topic, partition, offset, value):
        self._topic, self._partition, self._offset, self._value = topic, partition, offset, value

    def topic(self): return self._topic
    def partition(self): return self._partition


class FakeConsumer:
    def __init__(self, records):
        self.records = list(records)
        self.commits = []
        self.subscriptions = []
        self.seeks = []

    def poll(self, timeout):
        return self.records[0] if self.records else None

    def subscribe(self, topics): self.subscriptions.append(topics)

    def commit(self, *, message, asynchronous):
        self.commits.append(message.offset())
        self.records.pop(0)

    def seek(self, partition): self.seeks.append(partition)


def test_kafka_adapter_publish_retry_dlq_and_metadata_contract():
    producer = FakeProducer()
    message = EventMessage("tenant_a", {"event_id": "evt_1"},
                           idempotency_key="idem", correlation_id="corr", trace_id="trace",
                           max_attempts=2)
    no_records = FakeConsumer([])
    bus = KafkaEventBus(producer=producer, consumer=no_records)
    assert bus.publish(message) == message.message_id
    assert producer.records[0][0] == EVENTS_TOPIC
    assert producer.records[0][1] == b"tenant:tenant_a"
    assert producer.records[0][3] == partition_for_tenant("tenant_a", 16)
    decoded = json.loads(producer.records[0][2])
    assert decoded["correlation_id"] == "corr" and decoded["trace_id"] == "trace"

    consumer = FakeConsumer([FakeRecord(message)])
    bus = KafkaEventBus(producer=producer, consumer=consumer)
    attempts = []
    assert bus.consume(lambda delivery: (attempts.append(delivery.attempt),
            (_ for _ in ()).throw(RuntimeError("retry"))), limit=1) == 0
    assert consumer.commits == []
    assert consumer.seeks[0].offset == 0
    assert bus.consume(lambda delivery: (attempts.append(delivery.attempt),
            (_ for _ in ()).throw(RuntimeError("retry"))), limit=1) == 1
    assert attempts == [1, 2]
    assert consumer.commits == [0]
    assert producer.records[-1][0] == EVENTS_DLQ_TOPIC


def test_kafka_adapter_preserves_order_within_a_partition():
    messages = [EventMessage("tenant_a", {"n": number}) for number in (1, 2)]
    partition = partition_for_tenant("tenant_a", 16)
    records = [FakeRecord(message, offset=offset) for offset, message in enumerate(messages)]
    consumer = FakeConsumer(records)
    bus = KafkaEventBus(producer=FakeProducer(), consumer=consumer)
    seen = []
    assert bus.consume(lambda delivery: seen.append((delivery.partition,
            delivery.message.payload["n"])), limit=2) == 2
    assert seen == [(partition, 1), (partition, 2)]
    assert consumer.commits == [0, 1]


def test_kafka_retry_state_survives_consumer_adapter_restart(tmp_path):
    message = EventMessage("tenant_a", {"event_id": "restart"}, max_attempts=3)
    record = FakeRecord(message, offset=8)
    consumer = FakeConsumer([record])
    producer = FakeProducer()
    retry_path = tmp_path / "retry-state.sqlite"
    state = SQLiteRetryStateStore(retry_path)
    first_bus = KafkaEventBus(producer=producer, consumer=consumer,
                              retry_state_store=state)
    first_attempts = []
    assert first_bus.consume(lambda delivery: (first_attempts.append(delivery.attempt),
            (_ for _ in ()).throw(RuntimeError("retry"))), limit=1) == 0
    assert first_attempts == [1]

    # Recreate the consumer adapter and state-store object as after a process
    # restart; the uncommitted broker offset is retried with durable attempt 2.
    second_bus = KafkaEventBus(producer=producer, consumer=consumer,
                               retry_state_store=SQLiteRetryStateStore(retry_path))
    second_attempts = []
    assert second_bus.consume(lambda delivery: second_attempts.append(delivery.attempt), limit=1) == 1
    assert second_attempts == [2]
    import sqlite3
    connection = sqlite3.connect(retry_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM kafka_retry_state").fetchone()[0] == 0
    finally:
        connection.close()


def test_signed_to_kafka_processing_opensearch_alert_and_audit_harness(
        api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    monkeypatch.setattr(event_service, "process_detection_for_canonical_event",
                        lambda *args, **kwargs: {"detection_status": "deferred_for_test"})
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
                connection, worker_id="kafka-test", now=datetime.now(UTC), limit=1,
            )[0]
    finally:
        connection.close()

    message = EventMessage.from_canonical_event(
        event, outbox_id=entry.outbox_id, lease_token=entry.lease_token,
    )
    message = replace(message, correlation_id="corr-e2e", trace_id="trace-e2e")
    producer = FakeProducer()
    bus = KafkaEventBus(producer=producer, consumer=FakeConsumer([]))
    bus.publish(message)
    topic, _, raw, partition = producer.records[0]
    assert topic == EVENTS_TOPIC
    assert partition == partition_for_tenant("tenant_default", 16)

    broker_record = RawFakeRecord(topic, partition, 0, raw)
    broker_consumer = FakeConsumer([broker_record])
    bus = KafkaEventBus(producer=producer, consumer=broker_consumer)
    archive_client = FakeOpenSearch()
    archive = OpenSearchEventArchive(archive_client)
    calls, failures = [], []

    def handle(delivery):
        assert delivery.message.correlation_id == "corr-e2e"
        assert delivery.message.trace_id == "trace-e2e"
        calls.append(delivery.attempt)
        if len(calls) == 1:
            raise RuntimeError("temporary failure; broker record must be retried")
        connection = sqlite3.connect(database_path)
        connection.row_factory = sqlite3.Row
        try:
            with transaction(connection):
                boundary = EventProcessingBoundary(
                    accept=lambda item: item,
                    normalize=lambda item: item,
                    detect=lambda item: process_detection_for_canonical_event(
                        connection, event=item, ingestion_id=row["ingestion_id"],
                        raw_payload_ref=item.evidence[0].evidence_id,
                        request_id="kafka-e2e", source_ip=None,
                    ),
                )
                processed, _ = boundary.process(event)
                current = SQLiteEventOutbox().get(
                    connection, tenant_id=processed.tenant_id, outbox_id=entry.outbox_id,
                )
                if current.status == "leased":
                    assert SQLiteEventOutbox().complete(
                        connection, tenant_id=processed.tenant_id, outbox_id=entry.outbox_id,
                        lease_token=entry.lease_token, completed_at=datetime.now(UTC),
                    )
                archive.write(processed.tenant_id, processed)
        except Exception as exc:
            failures.append(exc)
            raise
        finally:
            connection.close()

    assert bus.consume(handle, consumer_id="harness", limit=1) == 0
    assert broker_consumer.commits == [] and broker_consumer.seeks[0].offset == 0
    assert bus.consume(handle, consumer_id="harness", limit=1) == 1
    assert calls == [1, 2] and failures == []
    broker_consumer.records.append(broker_record)  # broker redelivery after commit
    assert bus.consume(handle, consumer_id="harness", limit=1) == 1
    assert calls == [1, 2, 1]
    assert len(archive.search(EventQuery(tenant_id="tenant_default"))) == 1
    assert archive.search(EventQuery(tenant_id="tenant_b")) == []

    verify = sqlite3.connect(database_path)
    try:
        assert verify.execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_default'"
        ).fetchone()[0] == 1
        assert verify.execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_b'"
        ).fetchone()[0] == 0
        assert verify.execute(
            "SELECT status FROM event_outbox WHERE tenant_id='tenant_default' AND event_id=?",
            (event_id,),
        ).fetchone()[0] == "completed"
        assert verify.execute(
            "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.ingested'"
        ).fetchone()[0] == 1
        assert verify.execute(
            "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action LIKE 'detection.%'"
        ).fetchone()[0] >= 1
    finally:
        verify.close()


def test_postgres_config_and_lazy_optional_driver_boundary(monkeypatch):
    config = PostgresConfig.from_environment({
        "SENTINEL_POSTGRES_DSN": "postgresql://sentinel:secret@localhost/sentinel",
        "SENTINEL_POSTGRES_CONNECT_TIMEOUT": "9",
    })
    assert config.connect_timeout == 9
    assert PostgresBackend(config).name == "postgresql"
    with pytest.raises(ValueError):
        PostgresConfig.from_environment({})

    # The environment has no psycopg driver; absence fails clearly and does not
    # affect the active SQLite backend or application configuration.
    import sys
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(RuntimeError, match="optional psycopg"):
        PostgresBackend(config).connect()


def test_postgres_provider_connection_and_transaction_contract(monkeypatch):
    calls = []

    class FakeTransaction:
        def __enter__(self): calls.append("begin")
        def __exit__(self, exc_type, exc, traceback): calls.append("rollback" if exc_type else "commit")

    class FakeConnection:
        def transaction(self): return FakeTransaction()
        def close(self): calls.append("close")

    connection = FakeConnection()
    connect_options = []

    def fake_connect(dsn, *, connect_timeout, row_factory):
        connect_options.append((dsn, connect_timeout, row_factory))
        return connection

    monkeypatch.setitem(__import__("sys").modules, "psycopg", SimpleNamespace(
        connect=fake_connect,
        Error=Exception,
        IntegrityError=type("IntegrityError", (Exception,), {}),
        OperationalError=type("OperationalError", (Exception,), {}),
        DataError=type("DataError", (Exception,), {}),
    ))
    backend = PostgresBackend(PostgresConfig("postgresql://local/sentinel", 4))
    with backend.transaction() as conn:
        assert conn._connection is connection
    assert connect_options[0][:2] == ("postgresql://local/sentinel", 4)
    assert callable(connect_options[0][2])
    assert calls == ["begin", "commit", "close"]


def test_postgres_row_matches_sqlite_named_and_value_iteration():
    row = _HybridRow(("permission_code", "count"), ("events:read", 2))
    assert row[0] == "events:read"
    assert row["permission_code"] == "events:read"
    assert tuple(row) == ("events:read", 2)
    assert dict(row) == {"permission_code": "events:read", "count": 2}
    assert dict([row]) == {"events:read": 2}


def test_database_backend_selection_keeps_sqlite_default():
    assert build_database_backend({}).name == "sqlite"
    pg = build_database_backend({
        "SENTINEL_DATABASE_BACKEND": "postgresql",
        "SENTINEL_POSTGRES_DSN": "postgresql://isolated/test",
    })
    assert pg.name == "postgresql"
    assert pg.config.dsn == "postgresql://isolated/test"
    with pytest.raises(ValueError, match="SENTINEL_DATABASE_BACKEND"):
        build_database_backend({"SENTINEL_DATABASE_BACKEND": "mysql"})


def test_postgres_sql_translation_preserves_safe_parameterization_and_invariants():
    assert _replace_qmark_parameters("SELECT '?', value FROM items WHERE id=?") == \
        "SELECT '?', value FROM items WHERE id=%s"
    assert _replace_qmark_parameters("SELECT value LIKE 'https://%' WHERE id=?") == \
        "SELECT value LIKE 'https://%%' WHERE id=%s"
    ignored = _postgres_sql("INSERT OR IGNORE INTO items(id,name) VALUES(?,?)")
    assert ignored == "INSERT INTO items(id,name) VALUES(?,?) ON CONFLICT DO NOTHING"
    assert "STRING_AGG(DISTINCT r.name, ',')" in _postgres_sql(
        "SELECT GROUP_CONCAT(DISTINCT r.name) FROM roles r")
    assert _postgres_sql("BEGIN IMMEDIATE") == "BEGIN"
    assert "details_json::jsonb ->> 'nonce'" in _postgres_sql(
        "SELECT json_extract(details_json,'$.nonce') FROM audit_events")
    assert _adapt_parameter(True) is True
    trigger = _translate_trigger(
        "CREATE TRIGGER immutable BEFORE UPDATE ON audit_events "
        "WHEN NEW.id IS NOT OLD.id BEGIN SELECT RAISE(ABORT,'append only'); END")
    assert "IS DISTINCT FROM" in trigger
    assert "ERRCODE = '23514'" in trigger


def test_postgres_sql_passes_native_trigger_ddl_through_unchanged():
    statement = (
        "CREATE TRIGGER finding_status_guard BEFORE UPDATE OF status,status_changed_at "
        "ON findings FOR EACH ROW EXECUTE FUNCTION finding_status_guard_fn()"
    )
    assert _postgres_sql(statement) == statement


def test_sqlite_trigger_translation_and_unsupported_syntax_remain_safe():
    translated = _postgres_sql(
        "CREATE TRIGGER immutable BEFORE UPDATE ON audit_events "
        "WHEN NEW.id IS NOT OLD.id BEGIN SELECT RAISE(ABORT,'append only'); END"
    )
    assert "CREATE OR REPLACE FUNCTION immutable_fn()" in translated
    assert "CREATE TRIGGER immutable BEFORE UPDATE ON audit_events" in translated

    with pytest.raises(ValueError, match="unsupported SQLite trigger syntax"):
        _postgres_sql(
            "CREATE TRIGGER unsupported BEFORE UPDATE ON audit_events "
            "BEGIN UPDATE audit_events SET reason='x'; END"
        )

    with pytest.raises(ValueError, match="unsupported SQLite trigger syntax"):
        _postgres_sql(
            "CREATE TRIGGER unsupported_comment BEFORE UPDATE ON audit_events "
            "-- FOR EACH ROW EXECUTE FUNCTION fake_fn()\n"
            "BEGIN UPDATE audit_events SET reason='x'; END"
        )


def test_deployment_postgres_requires_explicit_tls_ca_and_tcp_host(tmp_path):
    dsn = tmp_path / "postgres-dsn"
    dsn.write_text("dbname=sentinel host=/tmp", encoding="utf-8")
    env = {"SENTINEL_TRANSPORT_PROFILE": "deployment", "SENTINEL_POSTGRES_DSN_FILE": str(dsn)}
    with pytest.raises(ValueError, match="requires SENTINEL_POSTGRES_TLS_CA"):
        PostgresConfig.from_environment(env)

    pytest.importorskip("psycopg")
    env["SENTINEL_POSTGRES_TLS_CA"] = str(tmp_path / "trust.pem")
    config = PostgresConfig.from_environment(env)
    with pytest.raises(ValueError, match="requires explicit TCP hosts"):
        PostgresBackend(config).connect()
    assert config.dsn not in repr(config)
