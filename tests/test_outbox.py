import json
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization

from backend.database.connection import transaction
from backend.detections import service as detection_service
from backend.detections.service import process_detection_for_canonical_event
from backend.events import service as event_service
from backend.events.canonical import CanonicalSecurityEvent
from backend.events.handoff import (
    SQLiteEventOutbox,
    SQLiteOutboxWorker,
    _persist_detection_failure,
    process_detection_outbox_item,
)
from backend.events.service import signing_message
from backend.events.synthetic import build_synthetic_event
from backend.events.workloads import issue_workload_key


def _new_event(client, database_path, tmp_path, *, idempotency_key=None, native_event=None):
    private_path = tmp_path / ("outbox-key-" + uuid.uuid4().hex + ".pem")
    credential = issue_workload_key(
        tenant_id="tenant_default", source_id="src_synthetic",
        source_instance_id="instance_synthetic", connector_id="con_synthetic",
        product="sentinel-synthetic", product_version="1",
        private_key_file=private_path, expires_in_days=1,
    )
    private_key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    payload = build_synthetic_event(idempotency_key=idempotency_key or uuid.uuid4().hex)
    if native_event is not None:
        payload["source_payload"]["native_event"] = native_event
    raw_body = json.dumps(payload, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    nonce = uuid.uuid4().hex
    path = "/api/v1/tenants/tenant_default/events"
    signature = private_key.sign(signing_message(
        method="POST", path=path, timestamp=timestamp, nonce=nonce, raw_body=raw_body,
    )).hex()
    response = client.post(path, content=raw_body, headers={
        "Content-Type": "application/json",
        "X-Sentinel-Key-Id": credential["key_id"],
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Nonce": nonce,
        "X-Sentinel-Signature": signature,
    })
    return response, raw_body, private_key, credential


def _connect(path):
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _now():
    return datetime.now(UTC) + timedelta(seconds=2)


def _accepted_outbox_event(api_env, tmp_path, *, retry_limit=5, monkeypatch=None):
    client, _, database_path = api_env
    if monkeypatch is not None:
        monkeypatch.setattr(event_service, "EVENT_OUTBOX",
                            SQLiteEventOutbox(retry_limit=retry_limit))
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202, response.text
    event_id = response.json()["event_id"]
    connection = _connect(database_path)
    try:
        row = connection.execute(
            "SELECT * FROM event_outbox WHERE tenant_id='tenant_default' AND event_id=?",
            (event_id,),
        ).fetchone()
        assert row is not None
        return database_path, event_id, row["outbox_id"]
    finally:
        connection.close()


def test_event_and_outbox_commit_atomically_without_raw_payload_duplication(api_env, tmp_path):
    database_path, event_id, outbox_id = _accepted_outbox_event(api_env, tmp_path)
    connection = _connect(database_path)
    try:
        event = connection.execute(
            "SELECT tenant_id,record_kind FROM security_events WHERE event_id=? ORDER BY record_kind",
            (event_id,),
        ).fetchall()
        assert len(event) == 1 and event[0]["record_kind"] == "normalized"
        ingestion_id = connection.execute(
            "SELECT ingestion_id FROM security_events WHERE event_id=?", (event_id,)
        ).fetchone()[0]
        assert connection.execute(
            "SELECT COUNT(*) FROM security_events WHERE ingestion_id=?", (ingestion_id,)
        ).fetchone()[0] == 2
        outbox = connection.execute(
            "SELECT * FROM event_outbox WHERE tenant_id='tenant_default' AND outbox_id=?",
            (outbox_id,),
        ).fetchone()
        assert outbox["status"] == "pending"
        assert outbox["event_id"] == event_id
        assert outbox["canonical_payload_ref"] == event_id
        canonical = json.loads(outbox["canonical_event_json"])
        assert "raw_source_payload" not in canonical
        assert canonical["evidence"][0]["evidence_id"].startswith("evd_")
        assert connection.execute(
            "SELECT COUNT(*) FROM event_outbox_history WHERE outbox_id=?", (outbox_id,)
        ).fetchone()[0] == 1
    finally:
        connection.close()


def test_duplicate_event_submission_creates_one_handoff(api_env, tmp_path):
    client, _, database_path = api_env
    response, raw_body, private_key, credential = _new_event(
        client, database_path, tmp_path, idempotency_key="duplicate-outbox-test",
    )
    assert response.status_code == 202 and response.json()["duplicate"] is False
    path = "/api/v1/tenants/tenant_default/events"
    timestamp, nonce = str(int(time.time())), uuid.uuid4().hex
    signature = private_key.sign(signing_message(
        method="POST", path=path, timestamp=timestamp, nonce=nonce, raw_body=raw_body,
    )).hex()
    duplicate = client.post(path, content=raw_body, headers={
        "Content-Type": "application/json", "X-Sentinel-Key-Id": credential["key_id"],
        "X-Sentinel-Timestamp": timestamp, "X-Sentinel-Nonce": nonce,
        "X-Sentinel-Signature": signature,
    })
    assert duplicate.status_code == 202 and duplicate.json()["duplicate"] is True
    connection = _connect(database_path)
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM event_outbox WHERE tenant_id='tenant_default' AND event_id=?",
            (response.json()["event_id"],),
        ).fetchone()[0] == 1
    finally:
        connection.close()


def test_outbox_enqueue_failure_rolls_back_event_and_acceptance(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env

    def fail_enqueue(connection, event):
        raise sqlite3.IntegrityError("injected outbox failure")

    monkeypatch.setattr(event_service.EVENT_OUTBOX, "enqueue", fail_enqueue)
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 503, response.text
    connection = _connect(database_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM raw_event_payloads").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM event_outbox").fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='event.ingested'"
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_outbox_lease_completion_and_tenant_isolation(api_env, tmp_path):
    database_path, event_id, outbox_id = _accepted_outbox_event(api_env, tmp_path)
    repo = SQLiteEventOutbox()
    connection = _connect(database_path)
    try:
        with transaction(connection):
            assert repo.get(connection, tenant_id="tenant_b", outbox_id=outbox_id) is None
            assert repo.complete(connection, tenant_id="tenant_b", outbox_id=outbox_id,
                                 lease_token="wrong", completed_at=_now()) is False
            claimed = repo.claim_batch(connection, worker_id="worker-a", now=_now(), limit=10)
            assert len(claimed) == 1
            entry = claimed[0]
            assert entry.tenant_id == "tenant_default" and entry.event_id == event_id
            assert entry.status == "leased" and entry.lease_token
            assert repo.complete(connection, tenant_id=entry.tenant_id,
                                 outbox_id=entry.outbox_id, lease_token=entry.lease_token,
                                 completed_at=_now()) is True
            assert repo.complete(connection, tenant_id=entry.tenant_id,
                                 outbox_id=entry.outbox_id, lease_token=entry.lease_token,
                                 completed_at=_now()) is False
        completed = repo.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
        assert completed.status == "completed" and completed.completed_at is not None
    finally:
        connection.close()


def test_outbox_release_returns_lease_to_ready_queue(api_env, tmp_path):
    database_path, _, outbox_id = _accepted_outbox_event(api_env, tmp_path)
    repo = SQLiteEventOutbox()
    connection = _connect(database_path)
    try:
        now = _now()
        with transaction(connection):
            entry = repo.claim_batch(connection, worker_id="worker-a", now=now, limit=1)[0]
            assert repo.release(connection, tenant_id="tenant_default", outbox_id=outbox_id,
                                lease_token=entry.lease_token,
                                available_at=now + timedelta(seconds=1))
        released = repo.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
        assert released.status == "pending" and released.retry_count == 0
        with transaction(connection):
            claimed = repo.claim_batch(connection, worker_id="worker-b",
                                       now=now + timedelta(seconds=2), limit=1)
            assert claimed[0].lease_owner == "worker-b"
            assert repo.dead_letter(
                connection, tenant_id="tenant_default", outbox_id=outbox_id,
                lease_token=claimed[0].lease_token, failed_at=now + timedelta(seconds=2),
                safe_error="x" * 1000,
            )
        dead = repo.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
        assert dead.status == "dead_letter" and len(dead.last_error) == 500
    finally:
        connection.close()


def test_outbox_concurrent_lease_contention_has_one_winner(api_env, tmp_path):
    database_path, _, _ = _accepted_outbox_event(api_env, tmp_path)
    barrier = threading.Barrier(2)

    def claim(worker):
        connection = _connect(database_path)
        try:
            barrier.wait(timeout=5)
            with transaction(connection):
                return SQLiteEventOutbox().claim_batch(
                    connection, worker_id=worker, now=_now(), limit=1,
                )
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(claim, ("worker-a", "worker-b")))
    assert sorted(len(result) for result in results) == [0, 1]


def test_expired_outbox_lease_is_reclaimed_with_new_token(api_env, tmp_path):
    database_path, _, outbox_id = _accepted_outbox_event(api_env, tmp_path)
    repo = SQLiteEventOutbox(retry_limit=2)
    connection = _connect(database_path)
    try:
        first_time = _now()
        with transaction(connection):
            first = repo.claim_batch(connection, worker_id="worker-a", now=first_time,
                                     lease_seconds=1, limit=1)[0]
        with transaction(connection):
            reclaimed = repo.claim_batch(
                connection, worker_id="worker-b", now=first_time + timedelta(seconds=2),
                lease_seconds=10, limit=1,
            )[0]
        assert reclaimed.outbox_id == outbox_id
        assert reclaimed.lease_token != first.lease_token
        assert reclaimed.lease_owner == "worker-b" and reclaimed.retry_count == 1
        with transaction(connection):
            assert repo.complete(connection, tenant_id="tenant_default", outbox_id=outbox_id,
                                 lease_token=first.lease_token, completed_at=_now()) is False
    finally:
        connection.close()


def test_outbox_retry_and_retry_limit_dead_letter(api_env, tmp_path, monkeypatch):
    database_path, _, outbox_id = _accepted_outbox_event(
        api_env, tmp_path, retry_limit=1, monkeypatch=monkeypatch,
    )
    repo = SQLiteEventOutbox()
    connection = _connect(database_path)
    try:
        now = _now()
        with transaction(connection):
            first = repo.claim_batch(connection, worker_id="worker-a", now=now, limit=1)[0]
            assert repo.retry(connection, tenant_id="tenant_default", outbox_id=outbox_id,
                              lease_token=first.lease_token, retry_at=now,
                              safe_error="first failure\nwith detail") is True
        pending = repo.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
        assert pending.status == "pending" and pending.retry_count == 1
        assert "\n" not in pending.last_error and len(pending.last_error) <= 500
        with transaction(connection):
            second = repo.claim_batch(connection, worker_id="worker-b", now=now, limit=1)[0]
            assert repo.retry(connection, tenant_id="tenant_default", outbox_id=outbox_id,
                              lease_token=second.lease_token, retry_at=now,
                              safe_error="retry exhausted") is True
        dead = repo.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
        assert dead.status == "dead_letter" and dead.retry_count == 1
        assert dead.lease_token is None and dead.completed_at is None
    finally:
        connection.close()


def test_expired_lease_at_retry_limit_dead_letters(api_env, tmp_path, monkeypatch):
    database_path, _, outbox_id = _accepted_outbox_event(
        api_env, tmp_path, retry_limit=0, monkeypatch=monkeypatch,
    )
    repo = SQLiteEventOutbox(retry_limit=0)
    connection = _connect(database_path)
    try:
        now = _now()
        with transaction(connection):
            first = repo.claim_batch(connection, worker_id="worker-a", now=now,
                                     lease_seconds=1, limit=1)[0]
        with transaction(connection):
            assert repo.claim_batch(connection, worker_id="worker-b",
                                    now=now + timedelta(seconds=2), limit=1) == []
        dead = repo.get(connection, tenant_id="tenant_default", outbox_id=outbox_id)
        assert dead.status == "dead_letter"
        assert dead.lease_token is None
        assert first.lease_token is not None
    finally:
        connection.close()


def test_duplicate_detection_delivery_does_not_duplicate_alert_or_lifecycle(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    monkeypatch.setattr(event_service, "process_detection_for_canonical_event",
                        lambda *args, **kwargs: {"detection_status": "deferred_for_test"})
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202
    connection = _connect(database_path)
    try:
        row = connection.execute(
            """SELECT o.*,e.ingestion_id FROM event_outbox o JOIN security_events e
               ON e.tenant_id=o.tenant_id AND e.event_id=o.event_id
               WHERE o.event_id=? AND e.record_kind='normalized'""",
            (response.json()["event_id"],),
        ).fetchone()
        event = CanonicalSecurityEvent.model_validate_json(row["canonical_event_json"])
        alerts_before = connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0]
        assert alerts_before == 0
        for _ in range(2):
            with transaction(connection):
                process_detection_for_canonical_event(
                    connection, event=event, ingestion_id=row["ingestion_id"],
                    raw_payload_ref=event.evidence[0].evidence_id,
                    request_id="outbox-redelivery", source_ip=None,
                )
        assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM detection_alert_transitions WHERE from_status IS NULL AND to_status='new'"
        ).fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM finding_transitions").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM detection_alert_findings").fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='detection.alert.created'"
        ).fetchone()[0] == 1
        for action in ("finding.created", "finding.alert.linked", "detection.evaluated"):
            assert connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE action=?", (action,)
            ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='detection.alert.duplicate'"
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_outbox_detection_failure_audit_survives_retry_and_is_attempt_idempotent(
        api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    monkeypatch.setattr(event_service, "process_detection_for_canonical_event",
                        lambda *args, **kwargs: {"detection_status": "deferred_for_test"})
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202
    worker = SQLiteOutboxWorker(
        connection_factory=lambda: _connect(database_path),
        handler=process_detection_outbox_item, worker_id="finding-failure-audit-worker",
        retry_delay_seconds=5,
    )
    original_link = detection_service.finding_service.link_finding_to_alert
    original_persist = _persist_detection_failure
    persisted_attempts = []

    def fail_link(*args, **kwargs):
        raise sqlite3.IntegrityError("controlled detection/link failure")

    def persist_twice(connection_factory, entry, event):
        persisted_attempts.append(entry.lease_token)
        original_persist(connection_factory, entry, event)
        original_persist(connection_factory, entry, event)

    monkeypatch.setattr(detection_service.finding_service, "link_finding_to_alert", fail_link)
    monkeypatch.setattr("backend.events.handoff._persist_detection_failure", persist_twice)
    now = _now()
    first = worker.run_once(now=now, limit=1)
    assert (first.retried, first.completed) == (1, 0)

    connection = _connect(database_path)
    assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM detection_alert_findings").fetchone()[0] == 0
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.error'"
    ).fetchone()[0] == 1
    assert len(persisted_attempts) == 1
    connection.close()

    second = worker.run_once(now=now + timedelta(seconds=6), limit=1)
    assert (second.retried, second.completed) == (1, 0)
    assert persisted_attempts[1] != persisted_attempts[0]
    connection = _connect(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.error'"
    ).fetchone()[0] == 2
    connection.close()

    monkeypatch.setattr(detection_service.finding_service, "link_finding_to_alert", original_link)
    third = worker.run_once(now=now + timedelta(seconds=12), limit=1)
    assert (third.completed, third.retried) == (1, 0)
    connection = _connect(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.error'"
    ).fetchone()[0] == 2
    assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM detection_alert_findings").fetchone()[0] == 1
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.alert.created'"
    ).fetchone()[0] == 1
    connection.close()


def test_local_worker_detection_and_completion_are_atomic_and_repeat_safe(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    monkeypatch.setattr(event_service, "process_detection_for_canonical_event",
                        lambda *args, **kwargs: {"detection_status": "deferred_for_test"})
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202
    worker = SQLiteOutboxWorker(
        connection_factory=lambda: _connect(database_path),
        handler=process_detection_outbox_item, worker_id="local-detection-worker",
    )
    now = _now()
    first = worker.run_once(now=now, limit=10)
    second = worker.run_once(now=now + timedelta(seconds=1), limit=10)
    assert (first.claimed, first.completed, first.retried, first.dead_lettered) == (1, 1, 0, 0)
    assert (second.claimed, second.completed) == (0, 0)
    connection = _connect(database_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM detection_alert_transitions WHERE from_status IS NULL"
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT status FROM event_outbox WHERE event_id=?",
            (response.json()["event_id"],),
        ).fetchone()[0] == "completed"
    finally:
        connection.close()


def test_local_worker_failure_retries_then_completes(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    monkeypatch.setattr(event_service, "process_detection_for_canonical_event",
                        lambda *args, **kwargs: {"detection_status": "deferred_for_test"})
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202
    calls = []

    def flaky_handler(connection, event, entry):
        calls.append(entry.outbox_id)
        if len(calls) == 1:
            raise RuntimeError("sensitive detail should not be stored")
        return {"detection_status": "processed"}

    worker = SQLiteOutboxWorker(
        connection_factory=lambda: _connect(database_path), handler=flaky_handler,
        worker_id="local-retry-worker", retry_delay_seconds=5,
    )
    now = _now()
    first = worker.run_once(now=now, limit=1)
    second = worker.run_once(now=now + timedelta(seconds=6), limit=1)
    assert (first.retried, first.completed) == (1, 0)
    assert (second.completed, second.dead_lettered) == (1, 0)
    connection = _connect(database_path)
    try:
        row = connection.execute(
            "SELECT status,retry_count,last_error FROM event_outbox WHERE event_id=?",
            (response.json()["event_id"],),
        ).fetchone()
        assert row[0] == "completed" and row[1] == 1
        assert row[2] == "RuntimeError"
        assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 0
    finally:
        connection.close()
