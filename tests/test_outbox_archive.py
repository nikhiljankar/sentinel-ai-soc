import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.correlation.outbox import CorrelationEventOutbox
from backend.database import migrations
from backend.database.connection import SQLiteBackend, transaction
from backend.events.handoff import SQLiteEventOutbox
from backend.events.outbox_archive import archive_completed, payload_digest
from backend.events.retention import RetentionAuthorizationError, apply_retention, set_legal_hold
from test_api_security import auth
from test_correlation import _canonical_event
from test_event_ingestion import _signed_headers
from test_outbox import _connect, _new_event
from test_retention_legal_hold import ADMIN, READER, TENANT, retention_database

PAST = datetime(2000, 1, 2, tzinfo=UTC)
QUEUES = {"event_outbox": SQLiteEventOutbox(), "correlation_outbox": CorrelationEventOutbox()}


def test_archival_releases_expiry_but_preserves_identity_and_history(retention_database):
    backend, runtime, postgres = retention_database
    with runtime() as conn:
        with transaction(conn):
            event_id = conn.execute("SELECT event_id FROM security_events WHERE tenant_id=?", (TENANT,)).fetchone()[0]
            event = _canonical_event(event_id=event_id)
            ids = {queue: repo.enqueue(conn, event) for queue, repo in QUEUES.items()}
            leases = {queue: repo.claim_batch(conn, worker_id="worker", now=datetime.now(UTC))[0]
                      for queue, repo in QUEUES.items()}
        assert archive_completed(tenant_id=TENANT, principal=ADMIN, completed_before=datetime.now(UTC),
                                 connection=conn) == dict.fromkeys(QUEUES, 0)
        with transaction(conn):
            for queue, repo in QUEUES.items():
                lease = leases[queue]
                assert repo.complete(conn, tenant_id=TENANT, outbox_id=ids[queue],
                                     lease_token=lease.lease_token, completed_at=PAST)
        set_legal_hold(tenant_id=TENANT, evidence_id="evd_test", principal=ADMIN, connection=conn)
        assert archive_completed(tenant_id=TENANT, principal=ADMIN, completed_before=PAST,
                                 connection=conn) == dict.fromkeys(QUEUES, 0)
        set_legal_hold(tenant_id=TENANT, evidence_id="evd_test", hold=False, principal=ADMIN, connection=conn)

    with runtime(READER) as conn:
        with pytest.raises(RetentionAuthorizationError):
            archive_completed(tenant_id=TENANT, principal=READER, completed_before=PAST, connection=conn)
        if postgres:
            with pytest.raises(sqlite3.DatabaseError, match="authorization"):
                with transaction(conn):
                    conn.execute("SELECT archive_event_outbox(?,?,1)", (TENANT, PAST.isoformat()))

    def archive():
        with runtime() as conn:
            return archive_completed(tenant_id=TENANT, principal=ADMIN, completed_before=PAST, connection=conn)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(archive), pool.submit(archive)
        results = [first.result(10), second.result(10)]
    assert {queue: sum(result[queue] for result in results) for queue in QUEUES} == dict.fromkeys(QUEUES, 1)
    assert archive() == dict.fromkeys(QUEUES, 0)

    with runtime() as conn:
        with pytest.raises(RetentionAuthorizationError):
            archive_completed(tenant_id="tenant_b", principal=ADMIN, completed_before=PAST, connection=conn)
        assert apply_retention(tenant_id=TENANT, principal=ADMIN, connection=conn)["deleted_events"] == 1
        with transaction(conn):
            for queue, repo in QUEUES.items():
                assert repo.enqueue(conn, event) == ids[queue]
                assert not repo.complete(conn, tenant_id=TENANT, outbox_id=ids[queue],
                                         lease_token=leases[queue].lease_token, completed_at=PAST)
                assert not repo.claim_batch(conn, worker_id="another-worker", now=datetime.now(UTC))
                assert conn.execute(f"""SELECT COUNT(*) FROM {queue}_history WHERE tenant_id=? AND outbox_id=?""",
                                    (TENANT, ids[queue])).fetchone()[0] == 3
                receipt = conn.execute(f"""SELECT payload_sha256,event_id FROM {queue}_identities
                    WHERE tenant_id=? AND outbox_id=? AND archived_at IS NOT NULL""",
                    (TENANT, ids[queue])).fetchone()
                assert tuple(receipt) == (payload_digest(leases[queue].event_json if queue == "event_outbox"
                                                       else leases[queue].canonical_event_json), event_id)
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(conn):
                conn.execute("DELETE FROM event_outbox_history WHERE tenant_id=?", (TENANT,))
        with pytest.raises(sqlite3.DatabaseError, match="append only|sealed"):
            with transaction(conn):
                conn.execute("""INSERT INTO event_outbox_history
                    (tenant_id,transition_id,outbox_id,to_status,reason,occurred_at)
                    VALUES(?,'forged',?,'completed','forged',?)""",
                    (TENANT, ids["event_outbox"], PAST.isoformat()))
        with pytest.raises(sqlite3.IntegrityError, match="archived handoff"):
            with transaction(conn):
                QUEUES["event_outbox"].enqueue(conn, event.model_copy(update={"summary": "different"}))
    with closing(backend.connect()) as conn:
        assert conn.execute("""SELECT COUNT(*) FROM audit_events
            WHERE tenant_id=? AND action='outbox.completed.archived'""", (TENANT,)).fetchone()[0] == 2
        assert conn.execute("""SELECT 1 FROM event_outbox_identities
            WHERE tenant_id=? AND event_id=? AND idempotency_sha256=?""",
            (TENANT, event_id, payload_digest("idem_test"))).fetchone()
        assert conn.execute("SELECT 1 FROM raw_event_payloads WHERE tenant_id='tenant_b'").fetchone()


def test_archive_rolls_back_when_audit_write_fails(retention_database):
    backend, runtime, _ = retention_database
    with closing(backend.connect()) as conn, transaction(conn):
        conn.execute("""CREATE TRIGGER test_reject_archive_audit BEFORE INSERT ON audit_events
            WHEN NEW.action='outbox.completed.archived'
            BEGIN SELECT RAISE(ABORT,'archive audit rejected'); END""")
    repo = QUEUES["event_outbox"]
    with runtime() as conn:
        with transaction(conn):
            event_id = conn.execute("SELECT event_id FROM security_events WHERE tenant_id=?", (TENANT,)).fetchone()[0]
            outbox_id = repo.enqueue(conn, _canonical_event(event_id=event_id))
            lease, = repo.claim_batch(conn, worker_id="worker", now=datetime.now(UTC))
            assert repo.complete(conn, tenant_id=TENANT, outbox_id=outbox_id,
                                 lease_token=lease.lease_token, completed_at=PAST)
        with pytest.raises(sqlite3.IntegrityError, match="archive audit rejected"):
            archive_completed(tenant_id=TENANT, principal=ADMIN, completed_before=PAST, connection=conn)
        with transaction(conn):
            assert repo.get(conn, tenant_id=TENANT, outbox_id=outbox_id).status == "completed"
            assert conn.execute("""SELECT archived_at FROM event_outbox_identities
                WHERE tenant_id=? AND outbox_id=?""", (TENANT, outbox_id)).fetchone()[0] is None


def test_upgrade_preserves_preexisting_history(tmp_path, monkeypatch):
    from test_correlation import _seed_workload_and_event

    class StopBeforeArchive(Exception):
        pass

    def stop(_):
        raise StopBeforeArchive()

    with closing(SQLiteBackend(lambda: tmp_path / "upgrade.sqlite").connect()) as conn:
        with monkeypatch.context() as mock:
            mock.setattr(migrations, "_migration_21", stop)
            with pytest.raises(StopBeforeArchive):
                migrations.migrate(conn)
        with transaction(conn):
            event_id, _ = _seed_workload_and_event(conn)
            event = _canonical_event(event_id=event_id)
            ids = {queue: repo.enqueue(conn, event) for queue, repo in QUEUES.items()}
        original = {queue: list(map(tuple, conn.execute(f"SELECT * FROM {queue}_history")))
                    for queue in QUEUES}
        assert migrations.migrate(conn) == migrations.migrate(conn) == migrations.LATEST_SCHEMA_VERSION
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        for queue in QUEUES:
            assert list(map(tuple, conn.execute(f"SELECT * FROM {queue}_history"))) == original[queue]
            assert conn.execute(f"""SELECT outbox_id FROM {queue}_identities
                WHERE tenant_id=? AND event_id=?""", (TENANT, event_id)).fetchone()[0] == ids[queue]


def test_archive_keeps_replay_and_ingestion_duplicate_behavior(api_env, tmp_path):
    client, token, path = api_env
    initial, body, private_key, credentials = _new_event(client, path, tmp_path)
    assert initial.status_code == 202, initial.text
    event_id = initial.json()["event_id"]
    with closing(_connect(path)) as conn, transaction(conn):
        for repo in QUEUES.values():
            lease, = repo.claim_batch(conn, worker_id="worker", now=datetime.now(UTC))
            assert repo.complete(conn, tenant_id=TENANT, outbox_id=lease.outbox_id,
                                 lease_token=lease.lease_token, completed_at=datetime.now(UTC))
    headers = auth(token("subject-a"))
    prefix = f"/api/v1/tenants/{TENANT}/events"
    archive = client.post(prefix + "/retention/outbox/archive",
                          params={"completed_before": datetime.now(UTC).isoformat()}, headers=headers)
    assert archive.status_code == 200, archive.text
    assert archive.json() == dict.fromkeys(QUEUES, 1)
    replay = client.post(prefix + f"/{event_id}/replay", headers=headers)
    assert replay.status_code == 200 and replay.json()["side_effects"] == "none"
    duplicate = client.post(prefix, content=body, headers=_signed_headers(
        credentials["key_id"], private_key, TENANT, body,
    ))
    assert duplicate.status_code == 202 and duplicate.json()["duplicate"]
    assert duplicate.json()["event_id"] == event_id
