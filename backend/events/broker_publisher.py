"""Durable outbox-to-broker publication."""

from datetime import UTC, datetime

from backend.events.bus import EventMessage
from backend.events.handoff import (
    SQLiteOutboxWorker,
    RetryableOutboxFailure,
)


class BrokerPublisher:
    """Publish leased canonical events through an event producer."""

    def __init__(self, producer):
        self.producer = producer

    def __call__(self, connection, event, entry):
        if event.tenant_id != entry.tenant_id:
            raise ValueError("Outbox tenant identity mismatch")

        if event.event_id != entry.event_id:
            raise ValueError("Outbox event identity mismatch")

        if event.schema_version != entry.event_schema_version:
            raise ValueError("Outbox schema version mismatch")

        if not entry.lease_token:
            raise ValueError("Active outbox lease required")

        message = EventMessage.from_canonical_event(
            event,
            outbox_id=entry.outbox_id,
        )

        acknowledgement = self.producer.publish(message)

        if acknowledgement != message.message_id:
            raise RetryableOutboxFailure(
                "broker_acknowledgement_mismatch"
            )

        return {
            "message_id": message.message_id,
            "event_id": message.event_id,
            "status": "acknowledged",
        }


def publish_batch(
    *,
    connection_factory,
    producer,
    worker_id,
    limit=1,
    now=None,
):
    """Execute a bounded durable publication batch."""

    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= 5
    ):
        raise ValueError("Publisher batch limit must be 1-5")

    worker = SQLiteOutboxWorker(
        connection_factory=connection_factory,
        handler=BrokerPublisher(producer),
        worker_id=worker_id,
        lease_seconds=120,
        retry_delay_seconds=5,
    )

    return worker.run_once(
        now=now or datetime.now(UTC),
        limit=limit,
    )
