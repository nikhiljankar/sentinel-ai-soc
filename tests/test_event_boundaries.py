from datetime import UTC

from backend.events.bus import (
    EVENTS_DLQ_TOPIC,
    EVENTS_TOPIC,
    EventMessage,
    InProcessEventBus,
    partition_for_tenant,
    tenant_partition_key,
)
from backend.events.storage import EventQuery, InMemoryEventArchive


def test_bus_fifo_tenant_and_idempotent_publish():
    bus = InProcessEventBus()
    first = EventMessage("tenant_a", {"n": 1}, idempotency_key="same",
                         correlation_id="corr", trace_id="trace")
    duplicate = EventMessage("tenant_a", {"n": 1}, idempotency_key="same")
    other_tenant = EventMessage("tenant_b", {"n": 2}, idempotency_key="same")
    assert bus.publish(first) == first.message_id
    assert bus.publish(duplicate) == first.message_id
    try:
        bus.publish(EventMessage("tenant_a", {"n": 9}, idempotency_key="same"))
    except ValueError:
        pass
    else:
        raise AssertionError("bus accepted conflicting idempotency content")
    bus.publish(other_tenant)
    received = []
    assert bus.consume(lambda delivery: received.append(delivery), limit=10) == 2
    assert [d.message.payload["n"] for d in received] == [1, 2]
    assert received[0].message.tenant_id == "tenant_a"
    assert received[0].message.correlation_id == "corr"
    assert received[0].attempt == 1


def test_bus_retry_then_dead_letter():
    bus = InProcessEventBus()
    message = EventMessage("tenant_a", {}, max_attempts=2)
    bus.publish(message)
    deliveries = []
    assert bus.consume(lambda d: (deliveries.append(d), (_ for _ in ()).throw(RuntimeError())), limit=2) == 2
    assert [d.attempt for d in deliveries] == [1, 2]
    assert len(bus.dead_letters) == 1
    assert bus.dead_letters[0].attempts == 2
    assert bus.dead_letters[0].message.tenant_id == "tenant_a"
    assert bus.dead_letters[0].topic == EVENTS_DLQ_TOPIC


def test_bus_tenant_order_isolation_and_deterministic_partition():
    bus = InProcessEventBus(partition_count=32)
    a1 = EventMessage("tenant_a", {"n": 1})
    a2 = EventMessage("tenant_a", {"n": 2})
    b1 = EventMessage("tenant_b", {"n": 3})
    assert a1.topic == EVENTS_TOPIC
    assert tenant_partition_key("tenant_a") == "tenant:tenant_a"
    assert partition_for_tenant("tenant_a", 32) == partition_for_tenant("tenant_a", 32)
    assert partition_for_tenant("tenant_a", 32) != partition_for_tenant("tenant_b", 32)
    for message in (a1, a2, b1):
        bus.publish(message)
    received = []
    assert bus.consume(lambda item: received.append(item), tenant_id="tenant_b") == 1
    assert [item.message.message_id for item in received] == [b1.message_id]
    assert bus.consume(lambda item: received.append(item), tenant_id="tenant_a") == 2
    assert [item.message.payload["n"] for item in received[1:]] == [1, 2]


def test_bus_duplicate_delivery_receipt_and_retry_recovery():
    bus = InProcessEventBus()
    message = EventMessage("tenant_a", {"event_id": "evt-a"}, max_attempts=3)
    bus.publish(message)
    attempts = []

    def flaky(delivery):
        attempts.append(delivery.attempt)
        if delivery.attempt == 1:
            raise RuntimeError("temporary")

    assert bus.consume(flaky, consumer_id="worker-a", limit=2) == 2
    assert attempts == [1, 2]
    bus.redeliver(message)
    assert bus.consume(flaky, consumer_id="worker-a", limit=1) == 1
    assert attempts == [1, 2]
    assert bus.receipt_count == 1


def test_local_archive_tenant_scope_retrieval_query_and_replay_reference():
    from datetime import datetime

    archive = InMemoryEventArchive()
    event = {"event_id": "evt_a", "tenant_id": "tenant_a",
             "source": {"source_id": "src_a"},
             "event_time": datetime(2026, 11, 15, tzinfo=UTC)}
    assert archive.write("tenant_a", event) == "evt_a"
    assert archive.retrieve("tenant_b", "evt_a") is None
    assert archive.search(EventQuery("tenant_a", source_id="src_a")) == [event]
    assert archive.search(EventQuery("tenant_a", start=datetime(2026, 11, 16, tzinfo=UTC))) == []
    assert archive.replay_reference("tenant_a", "evt_a")["event_id"] == "evt_a"
    try:
        archive.write("tenant_b", event)
    except ValueError:
        pass
    else:
        raise AssertionError("archive accepted cross-tenant event")
