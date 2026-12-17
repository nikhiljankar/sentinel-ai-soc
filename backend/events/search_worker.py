"""Bounded Kafka-to-OpenSearch projection using a dedicated consumer group."""

import argparse
import json
import os

from backend.events.bus import EVENTS_TOPIC, EVENT_SCHEMA_VERSION
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.kafka_bus import KafkaEventBus, SQLiteRetryStateStore
from backend.events.storage import OpenSearchEventArchive

SEARCH_GROUP = "sentinel-opensearch-projection-v1"


def project_batch(bus, archive, *, limit):
    if not 1 <= limit <= 100:
        raise ValueError("Projection batch size must be between 1 and 100")

    def project(delivery):
        message = delivery.message
        if message.topic != EVENTS_TOPIC or message.schema_version != EVENT_SCHEMA_VERSION:
            raise ValueError("Unsupported event projection message")
        event = CanonicalSecurityEvent.model_validate_json(json.dumps(message.payload))
        if event.tenant_id != message.tenant_id or event.event_id != message.event_id:
            raise ValueError("Projection event identity does not match the delivery envelope")
        archive.write(message.tenant_id, event)

    return bus.consume(project, consumer_id=SEARCH_GROUP, limit=limit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--prepare-index", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.limit <= 100:
        parser.error("--limit must be between 1 and 100")
    analyst_fields = os.environ.get("SENTINEL_SEARCH_ANALYST_FIELDS") == "1"
    if args.prepare_index:
        archive = OpenSearchEventArchive.from_environment(analyst_fields=analyst_fields)
        try:
            archive.ensure_index()
        finally:
            archive.client.close()
        return
    state_path = os.environ.get("SENTINEL_SEARCH_RETRY_STATE_PATH")
    if not state_path:
        parser.error("SENTINEL_SEARCH_RETRY_STATE_PATH is required")
    general_path = os.environ.get("SENTINEL_KAFKA_RETRY_STATE_PATH")
    if general_path and os.path.realpath(general_path) == os.path.realpath(state_path):
        parser.error("Search requires a separate retry-state file")
    archive = OpenSearchEventArchive.from_environment(analyst_fields=analyst_fields)
    try:
        bus = KafkaEventBus(group_id=SEARCH_GROUP, retry_state_store=SQLiteRetryStateStore(state_path))
        try:
            # Index and topic provisioning stay with their existing setup roles.
            print(project_batch(bus, archive, limit=args.limit))
        finally:
            bus.close()
    finally:
        archive.client.close()


if __name__ == "__main__":
    main()
