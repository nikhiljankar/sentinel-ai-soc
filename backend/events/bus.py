"""Broker-neutral event contracts and deterministic in-process adapter.

The interfaces describe a Kafka/Redpanda-compatible contract. No broker client
or runtime integration is implemented here.
"""
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from hashlib import sha256
from threading import RLock
from typing import Any, Protocol
from uuid import uuid4

EVENTS_TOPIC = "sentinel.security.events.v1"
EVENTS_DLQ_TOPIC = "sentinel.security.events.dlq.v1"
EVENT_SCHEMA_VERSION = "sentinel.security-event/1.0.0"


def tenant_partition_key(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not tenant_id or any(ord(c) < 32 for c in tenant_id):
        raise ValueError("tenant_id is required and must be safe")
    return "tenant:" + tenant_id


def partition_for_tenant(tenant_id: str, partition_count: int) -> int:
    if isinstance(partition_count, bool) or not isinstance(partition_count, int) or partition_count < 1:
        raise ValueError("partition_count must be a positive integer")
    digest = sha256(tenant_partition_key(tenant_id).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % partition_count


@dataclass(frozen=True)
class EventMessage:
    tenant_id: str
    payload: dict[str, Any]
    message_id: str = field(default_factory=lambda: "msg_" + uuid4().hex)
    idempotency_key: str | None = None
    correlation_id: str | None = None
    trace_id: str | None = None
    attempt: int = 0
    max_attempts: int = 3
    published_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    event_id: str | None = None
    schema_version: str = EVENT_SCHEMA_VERSION
    topic: str = EVENTS_TOPIC
    partition_key: str | None = None
    source_id: str | None = None
    source_instance_id: str | None = None
    outbox_id: str | None = None
    lease_token: str | None = None

    def __post_init__(self):
        if not self.tenant_id or any(ord(char) < 32 for char in self.tenant_id):
            raise ValueError("tenant_id is required and must be safe")
        if not self.message_id:
            raise ValueError("message_id is required")
        if self.max_attempts < 1 or self.attempt < 0 or self.attempt >= self.max_attempts:
            raise ValueError("retry attempt metadata is invalid")
        if self.topic not in {EVENTS_TOPIC, EVENTS_DLQ_TOPIC}:
            raise ValueError("unsupported event topic")
        expected_key = tenant_partition_key(self.tenant_id)
        if self.partition_key is not None and self.partition_key != expected_key:
            raise ValueError("partition key must be derived from tenant identity")
        object.__setattr__(self, "partition_key", expected_key)
        if self.event_id is None:
            object.__setattr__(self, "event_id", self.payload.get("event_id") or self.message_id)
        if not self.event_id or not self.schema_version:
            raise ValueError("event identity and schema version are required")

    @property
    def idempotency_scope(self):
        if self.idempotency_key is None:
            return None
        return (self.tenant_id, self.source_id or "", self.source_instance_id or "",
                self.idempotency_key)

    @classmethod
    def from_canonical_event(cls, event, *, outbox_id=None, lease_token=None,
                             attempt=0, max_attempts=3):
        payload = event.model_dump(mode="json", exclude={"raw_source_payload"})
        source = event.source
        return cls(
            tenant_id=event.tenant_id, payload=payload,
            message_id=outbox_id or "msg_" + uuid4().hex,
            event_id=event.event_id, schema_version=event.schema_version,
            idempotency_key=event.idempotency_key,
            correlation_id=event.correlation_id, source_id=source.source_id,
            source_instance_id=source.source_instance_id, outbox_id=outbox_id,
            lease_token=lease_token, attempt=attempt, max_attempts=max_attempts,
        )


@dataclass(frozen=True)
class Delivery:
    message: EventMessage
    delivery_id: str
    delivered_at: datetime
    attempt: int
    consumer_id: str
    topic: str
    partition: int


@dataclass(frozen=True)
class DeadLetter:
    message: EventMessage
    failed_at: datetime
    attempts: int
    error: str
    topic: str = EVENTS_DLQ_TOPIC


class EventProducer(Protocol):
    def publish(self, message: EventMessage) -> str: ...


class EventConsumer(Protocol):
    def subscribe(self, handler: Callable[[Delivery], None], *,
                  consumer_id: str = "default", tenant_id: str | None = None) -> None: ...
    def consume(self, handler: Callable[[Delivery], None], *,
                consumer_id: str = "default", tenant_id: str | None = None,
                limit: int | None = None) -> int: ...


class EventBus(EventProducer, EventConsumer, Protocol):
    """Producer/consumer port for future Kafka or Redpanda adapters."""


class InProcessEventBus:
    """Per-tenant FIFO adapter with local retries and consumer receipts.

    It provides no durability across process restarts and is not a broker.
    """

    def __init__(self, *, partition_count=16):
        if isinstance(partition_count, bool) or not isinstance(partition_count, int) or partition_count < 1:
            raise ValueError("partition_count must be a positive integer")
        self.partition_count = partition_count
        self._queues: dict[str, deque[EventMessage]] = {}
        self._ready_tenants = deque()
        self._scheduled_tenants = set()
        self._subscribers = []
        self._seen_idempotency: dict[tuple[str, str, str, str], tuple[str, dict[str, Any]]] = {}
        self._receipts: set[tuple[str, str, str]] = set()
        self._dead_letters: list[DeadLetter] = []
        self._lock = RLock()

    @property
    def dead_letters(self):
        with self._lock:
            return tuple(self._dead_letters)

    @property
    def receipt_count(self):
        with self._lock:
            return len(self._receipts)

    def _schedule(self, tenant_id):
        queue = self._queues.get(tenant_id)
        if queue and tenant_id not in self._scheduled_tenants:
            self._scheduled_tenants.add(tenant_id)
            self._ready_tenants.append(tenant_id)

    def _enqueue(self, message, *, front=False):
        queue = self._queues.setdefault(message.tenant_id, deque())
        if front:
            queue.appendleft(message)
        else:
            queue.append(message)
        self._schedule(message.tenant_id)

    def publish(self, message: EventMessage) -> str:
        with self._lock:
            scope = message.idempotency_scope
            if scope is not None and scope in self._seen_idempotency:
                event_id, original_payload, message_id = self._seen_idempotency[scope]
                supplied_event_id = message.payload.get("event_id")
                if ((supplied_event_id is not None and event_id != supplied_event_id)
                        or original_payload != message.payload):
                    raise ValueError("idempotency key conflicts with a published event")
                return message_id
            if scope is not None:
                stable_event_id = message.payload.get("event_id")
                self._seen_idempotency[scope] = (stable_event_id, dict(message.payload), message.message_id)
            self._enqueue(message)
        return message.message_id

    def redeliver(self, message: EventMessage) -> None:
        """Inject a broker-style duplicate for adapter tests and recovery drills."""
        with self._lock:
            self._enqueue(message)

    def subscribe(self, handler, *, consumer_id="default", tenant_id=None):
        if not consumer_id or len(consumer_id) > 128:
            raise ValueError("consumer_id must be bounded and non-empty")
        if tenant_id is not None:
            tenant_partition_key(tenant_id)
        with self._lock:
            self._subscribers.append((consumer_id, tenant_id, handler))

    def _take(self, tenant_id=None):
        if tenant_id is not None:
            queue = self._queues.get(tenant_id)
            return queue.popleft() if queue else None
        while self._ready_tenants:
            selected_tenant = self._ready_tenants.popleft()
            self._scheduled_tenants.discard(selected_tenant)
            queue = self._queues.get(selected_tenant)
            if queue:
                return queue.popleft()
        return None

    def consume(self, handler, *, consumer_id="default", tenant_id=None, limit=None):
        if not consumer_id or len(consumer_id) > 128:
            raise ValueError("consumer_id must be bounded and non-empty")
        if tenant_id is not None:
            tenant_partition_key(tenant_id)
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
            raise ValueError("limit must be a non-negative integer")
        consumed = 0
        while limit is None or consumed < limit:
            with self._lock:
                message = self._take(tenant_id)
            if message is None:
                break
            receipt_key = (consumer_id, message.tenant_id, message.message_id)
            with self._lock:
                already_processed = receipt_key in self._receipts
            attempt = message.attempt + 1
            if not already_processed:
                delivery = Delivery(
                    message=message, delivery_id="dly_" + uuid4().hex,
                    delivered_at=datetime.now(UTC), attempt=attempt,
                    consumer_id=consumer_id, topic=message.topic,
                    partition=partition_for_tenant(message.tenant_id, self.partition_count),
                )
                try:
                    handler(delivery)
                except Exception as exc:
                    if attempt < message.max_attempts:
                        with self._lock:
                            self._enqueue(replace(message, attempt=attempt), front=True)
                    else:
                        with self._lock:
                            self._dead_letters.append(DeadLetter(
                                message=message, failed_at=datetime.now(UTC),
                                attempts=attempt, error=type(exc).__name__,
                            ))
                else:
                    with self._lock:
                        self._receipts.add(receipt_key)
            consumed += 1
            with self._lock:
                self._schedule(message.tenant_id)
        return consumed

    def consume_subscribers(self, *, limit=None):
        with self._lock:
            subscribers = tuple(self._subscribers)
        consumed = 0
        for consumer_id, tenant_id, handler in subscribers:
            remaining = None if limit is None else max(0, limit - consumed)
            consumed += self.consume(handler, consumer_id=consumer_id,
                                     tenant_id=tenant_id, limit=remaining)
            if limit is not None and consumed >= limit:
                break
        return consumed
