"""Optional Kafka/Redpanda adapter for the broker-neutral event bus port.

The adapter uses confluent-kafka when constructed without injected test clients.
It is not started by the API and the dependency is intentionally optional.
"""
import json
import os
import sqlite3
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from threading import RLock
from types import SimpleNamespace
from typing import Protocol

from backend.events.bus import (
    EVENTS_DLQ_TOPIC,
    EVENTS_TOPIC,
    Delivery,
    EventMessage,
    partition_for_tenant,
)
from backend.security.transport import deployment_transport


def _message_json(message: EventMessage):
    value = asdict(message)
    value["published_at"] = message.published_at.isoformat()
    return json.dumps(value, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _message_from_json(raw):
    value = json.loads(raw.decode("utf-8"))
    value["published_at"] = datetime.fromisoformat(value["published_at"])
    return EventMessage(**value)


class KafkaEventBus:
    """Confluent Kafka API adapter; usable with Kafka or Redpanda brokers.

    Automatic offset commits are disabled. A source offset is committed only
    after successful processing or after its dead-letter publish is confirmed.
    On retryable failure the offset remains uncommitted, preserving order in
    that partition while the consumer retries the same record.
    """

    def __init__(self, *, bootstrap_servers=None, group_id="sentinel-event-processors",
                 partition_count=16, producer=None, consumer=None, admin_client=None,
                 retry_state_store=None):
        if (not group_id or isinstance(partition_count, bool)
                or not isinstance(partition_count, int) or partition_count < 1):
            raise ValueError("group_id and positive partition_count are required")
        self.partition_count = partition_count
        self._group_id = group_id
        self._producer = producer
        self._consumer = consumer
        self._admin = admin_client
        self._subscribers: dict[str, tuple[str | None, Callable]] = {}
        self._lock = RLock()
        real_client_requested = producer is None or consumer is None
        if producer is None or consumer is None:
            try:
                from confluent_kafka import Consumer, Producer
                from confluent_kafka.admin import AdminClient
            except ImportError as exc:
                raise RuntimeError(
                    "KafkaEventBus requires the optional confluent-kafka package"
                ) from exc
            servers = bootstrap_servers or os.environ.get("SENTINEL_KAFKA_BOOTSTRAP_SERVERS")
            if not servers:
                raise ValueError("Kafka bootstrap servers are required")
            transport = {"bootstrap.servers": servers}
            ca_file = os.environ.get("SENTINEL_KAFKA_TLS_CA")
            cert_file = os.environ.get("SENTINEL_KAFKA_TLS_CERT")
            key_file = os.environ.get("SENTINEL_KAFKA_TLS_KEY")
            if bool(cert_file) != bool(key_file) or (cert_file and not ca_file):
                raise ValueError("Kafka client TLS identity requires CA, certificate and key")
            if deployment_transport() and not cert_file:
                raise ValueError("deployment Kafka requires a mutually authenticated TLS listener")
            if ca_file:
                transport.update({
                    "security.protocol": "SSL",
                    "ssl.ca.location": ca_file,
                    "ssl.endpoint.identification.algorithm": "https",
                    "enable.ssl.certificate.verification": True,
                })
            if cert_file:
                transport.update({"ssl.certificate.location": cert_file,
                                  "ssl.key.location": key_file})
            self._producer = producer or Producer({**transport,
                                                   "enable.idempotence": True,
                                                   "acks": "all"})
            self._consumer = consumer or Consumer({
                **transport, "group.id": group_id,
                "enable.auto.commit": False, "enable.auto.offset.store": False,
                "auto.offset.reset": "earliest",
            })
            self._admin = admin_client or AdminClient(transport)
        if retry_state_store is None:
            if real_client_requested:
                state_path = os.environ.get("SENTINEL_KAFKA_RETRY_STATE_PATH")
                if not state_path:
                    raise ValueError(
                        "SENTINEL_KAFKA_RETRY_STATE_PATH is required for durable broker retries"
                    )
                retry_state_store = SQLiteRetryStateStore(state_path)
            else:
                retry_state_store = InMemoryRetryStateStore()
        self._retry_state = retry_state_store
        self._consumer.subscribe([EVENTS_TOPIC])

    def close(self):
        self._consumer.close()

    def ensure_topics(self, *, replication_factor=1):
        if self._admin is None:
            raise RuntimeError("topic administration client is unavailable")
        if (isinstance(replication_factor, bool) or not isinstance(replication_factor, int)
                or replication_factor < 1):
            raise ValueError("replication_factor must be a positive integer")
        from confluent_kafka import KafkaError, KafkaException
        from confluent_kafka.admin import NewTopic
        topics = [NewTopic(EVENTS_TOPIC, num_partitions=self.partition_count,
                           replication_factor=replication_factor),
                  NewTopic(EVENTS_DLQ_TOPIC, num_partitions=self.partition_count,
                           replication_factor=replication_factor)]
        futures = self._admin.create_topics(topics, request_timeout=10)
        for future in futures.values():
            try:
                future.result()
            except KafkaException as exc:
                if not exc.args or exc.args[0].code() != KafkaError.TOPIC_ALREADY_EXISTS:
                    raise

    def _produce_confirmed(self, topic, key, value):
        errors = []
        message = _message_from_json(value)
        partition = partition_for_tenant(message.tenant_id, self.partition_count)
        self._producer.produce(topic, key=key, value=value, partition=partition,
                               on_delivery=lambda error, record: errors.append(error) if error else None)
        pending = self._producer.flush(10)
        if pending:
            raise TimeoutError("Kafka publish was not acknowledged before timeout")
        if errors:
            raise RuntimeError("Kafka publish was not acknowledged") from errors[0]

    def publish(self, message: EventMessage) -> str:
        if message.topic not in {EVENTS_TOPIC, EVENTS_DLQ_TOPIC}:
            raise ValueError("unsupported event topic")
        self._produce_confirmed(message.topic, message.partition_key.encode("utf-8"),
                                _message_json(message))
        return message.message_id

    def subscribe(self, handler, *, consumer_id="default", tenant_id=None):
        if not consumer_id or len(consumer_id) > 128:
            raise ValueError("consumer_id must be bounded and non-empty")
        if tenant_id is not None:
            raise ValueError("Kafka consumers subscribe to a group; tenant authorization belongs in processing")
        self._subscribers[consumer_id] = (tenant_id, handler)
        self._consumer.subscribe([EVENTS_TOPIC])

    def consume(self, handler, *, consumer_id="default", tenant_id=None, limit=None):
        if tenant_id is not None:
            raise ValueError("Kafka consumers subscribe to a group; tenant authorization belongs in processing")
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
            raise ValueError("limit must be a non-negative integer")
        consumed = 0
        while limit is None or consumed < limit:
            record = self._consumer.poll(0.2)
            if record is None:
                break
            if record.error():
                raise RuntimeError("Kafka consumer returned a broker error")
            message = _message_from_json(record.value())
            if message.topic != EVENTS_TOPIC:
                continue
            key = (record.topic(), record.partition(), record.offset())
            attempt = self._retry_state.next_attempt(key)
            delivery = Delivery(
                message=message, delivery_id=f"{record.topic()}:{record.partition()}:{record.offset()}",
                delivered_at=datetime.now().astimezone(), attempt=attempt,
                consumer_id=consumer_id, topic=record.topic(), partition=record.partition(),
            )
            try:
                handler(delivery)
            except Exception as exc:
                if attempt < message.max_attempts:
                    try:
                        from confluent_kafka import TopicPartition
                    except ImportError:
                        TopicPartition = lambda topic, partition, offset: SimpleNamespace(
                            topic=topic, partition=partition, offset=offset)
                    self._consumer.seek(TopicPartition(record.topic(), record.partition(),
                                                       record.offset()))
                else:
                    dead = EventMessage(
                        tenant_id=message.tenant_id, payload={
                            "original": json.loads(_message_json(message)),
                            "error": type(exc).__name__, "attempts": attempt,
                        }, message_id=message.message_id, event_id=message.event_id,
                        idempotency_key=message.idempotency_key,
                        correlation_id=message.correlation_id, trace_id=message.trace_id,
                        attempt=attempt - 1, max_attempts=message.max_attempts,
                        schema_version=message.schema_version, topic=EVENTS_DLQ_TOPIC,
                        partition_key=message.partition_key, source_id=message.source_id,
                        source_instance_id=message.source_instance_id,
                        outbox_id=message.outbox_id,
                    )
                    self._produce_confirmed(EVENTS_DLQ_TOPIC,
                                            message.partition_key.encode("utf-8"),
                                            _message_json(dead))
                    self._consumer.commit(message=record, asynchronous=False)
                    self._retry_state.clear(key)
                    consumed += 1
                break
            self._consumer.commit(message=record, asynchronous=False)
            self._retry_state.clear(key)
            consumed += 1
        return consumed

    def consume_subscribers(self, *, limit=None):
        total = 0
        for consumer_id, (_, handler) in tuple(self._subscribers.items()):
            remaining = None if limit is None else max(0, limit - total)
            total += self.consume(handler, consumer_id=consumer_id, limit=remaining)
            if limit is not None and total >= limit:
                break
        return total


class RetryStateStore(Protocol):
    """Persistent delivery attempt state keyed by broker topic/partition/offset."""

    def next_attempt(self, key: tuple[str, int, int]) -> int: ...
    def clear(self, key: tuple[str, int, int]) -> None: ...


class InMemoryRetryStateStore:
    """Development/test retry tracking; lost on process restart."""

    def __init__(self):
        self._attempts = {}
        self._lock = RLock()

    def next_attempt(self, key):
        with self._lock:
            self._attempts[key] = self._attempts.get(key, 0) + 1
            return self._attempts[key]

    def clear(self, key):
        with self._lock:
            self._attempts.pop(key, None)


class SQLiteRetryStateStore:
    """Durable local attempt counter, separate from the live control-plane DB.

    Production deployments spanning hosts should provide a shared durable
    RetryStateStore implementation. This adapter is suitable for a local broker
    process and can be placed on a persistent development volume.
    """

    def __init__(self, path):
        if not isinstance(path, (str, os.PathLike)) or str(path) == ":memory:":
            raise ValueError("retry state requires a persistent SQLite file path")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("""CREATE TABLE IF NOT EXISTS kafka_retry_state(
                topic TEXT NOT NULL, partition_id INTEGER NOT NULL, message_offset INTEGER NOT NULL,
                attempt INTEGER NOT NULL CHECK(attempt > 0),
                PRIMARY KEY(topic, partition_id, message_offset))""")
            connection.commit()
        finally:
            connection.close()

    def next_attempt(self, key):
        topic, partition, offset = key
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT attempt FROM kafka_retry_state WHERE topic=? AND partition_id=? AND message_offset=?",
                key,
            ).fetchone()
            attempt = 1 if row is None else row[0] + 1
            connection.execute(
                """INSERT INTO kafka_retry_state(topic,partition_id,message_offset,attempt)
                   VALUES(?,?,?,?) ON CONFLICT(topic,partition_id,message_offset)
                   DO UPDATE SET attempt=excluded.attempt""",
                (topic, partition, offset, attempt),
            )
            connection.commit()
            return attempt
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def clear(self, key):
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            connection.execute(
                "DELETE FROM kafka_retry_state WHERE topic=? AND partition_id=? AND message_offset=?",
                key,
            )
            connection.commit()
        finally:
            connection.close()
