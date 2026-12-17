import json
import sqlite3
from datetime import UTC, datetime

from test_outbox import _new_event

from backend.database.connection import transaction
from backend.detections.service import process_detection_for_canonical_event
from backend.events import service as event_service
from backend.events.bus import EventMessage, InProcessEventBus
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.handoff import SQLiteEventOutbox
from backend.events.processing import EventProcessingBoundary
from backend.events.storage import EventQuery, InMemoryEventArchive


def test_signed_event_outbox_bus_processing_detection_storage_audit_e2e(
        api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    # Keep the production synchronous path untouched while this test explicitly
    # exercises the downstream outbox/bus pipeline.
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
        assert row is not None
        event = CanonicalSecurityEvent.model_validate_json(row["canonical_event_json"])
        assert event.tenant_id == "tenant_default" and event.event_id == event_id
        assert "raw_source_payload" not in json.loads(row["canonical_event_json"])
        now = datetime.now(UTC)
        with transaction(connection):
            leased = SQLiteEventOutbox().claim_batch(
                connection, worker_id="e2e", now=now, limit=1,
            )[0]
        assert leased.outbox_id == row["outbox_id"]
        # Tenant scoping is applied at retrieval as well as event acceptance.
        assert SQLiteEventOutbox().get(
            connection, tenant_id="tenant_b", outbox_id=leased.outbox_id,
        ) is None
    finally:
        connection.close()

    bus = InProcessEventBus(partition_count=16)
    message = EventMessage.from_canonical_event(
        event, outbox_id=leased.outbox_id, lease_token=leased.lease_token,
        max_attempts=3,
    )
    assert bus.publish(message) == leased.outbox_id
    archive = InMemoryEventArchive()
    calls = []
    processing_errors = []

    def handle(delivery):
        calls.append(delivery.attempt)
        if delivery.attempt == 1:
            raise RuntimeError("transient processing failure")
        try:
            canonical = CanonicalSecurityEvent.model_validate_json(
                json.dumps(delivery.message.payload)
            )
            conn = sqlite3.connect(database_path)
            conn.row_factory = sqlite3.Row
            try:
                with transaction(conn):
                    boundary = EventProcessingBoundary(
                        accept=lambda value: value,
                        normalize=lambda value: value,
                        detect=lambda value: process_detection_for_canonical_event(
                            conn, event=value, ingestion_id=row["ingestion_id"],
                            raw_payload_ref=value.evidence[0].evidence_id,
                            request_id="e2e-worker", source_ip=None,
                        ),
                    )
                    processed, _ = boundary.process(canonical)
                    assert SQLiteEventOutbox().complete(
                        conn, tenant_id=processed.tenant_id, outbox_id=leased.outbox_id,
                        lease_token=leased.lease_token,
                        completed_at=datetime.now(UTC),
                    )
                archive.write(processed.tenant_id, processed.model_dump(mode="json"))
            finally:
                conn.close()
        except Exception as exc:
            processing_errors.append(type(exc).__name__ + ": " + str(exc))
            raise

    assert bus.consume(handle, consumer_id="e2e-worker", limit=2) == 2
    assert calls == [1, 2]
    assert processing_errors == []
    assert bus.dead_letters == ()
    before_duplicate = sqlite3.connect(database_path).execute(
        "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_default'"
    ).fetchone()[0]
    bus.redeliver(message)
    assert bus.consume(handle, consumer_id="e2e-worker", limit=1) == 1
    assert calls == [1, 2]
    assert archive.retrieve("tenant_b", event_id) is None
    assert len(archive.search(EventQuery(tenant_id="tenant_default"))) == 1

    verify = sqlite3.connect(database_path)
    verify.row_factory = sqlite3.Row
    try:
        alert_count = verify.execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_default'"
        ).fetchone()[0]
        assert alert_count >= 1 and alert_count == before_duplicate
        assert verify.execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_b'"
        ).fetchone()[0] == 0
        assert verify.execute(
            """SELECT COUNT(*) FROM detection_alert_transitions
               WHERE from_status IS NULL AND to_status='new'"""
        ).fetchone()[0] >= 1
        assert verify.execute(
            "SELECT status FROM event_outbox WHERE tenant_id='tenant_default' AND event_id=?",
            (event_id,),
        ).fetchone()[0] == "completed"
        assert verify.execute(
            "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action LIKE 'detection.%'"
        ).fetchone()[0] >= 1
        assert verify.execute(
            "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.ingested'"
        ).fetchone()[0] == 1
        assert verify.execute(
            "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_default'"
        ).fetchone()[0] == verify.execute(
            "SELECT COUNT(DISTINCT tenant_id || ':' || alert_id) FROM detection_alerts"
        ).fetchone()[0]
    finally:
        verify.close()
