from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from threading import Event
from time import perf_counter

from backend.database.connection import transaction
from backend.correlation.outbox import CorrelationEventOutbox
from backend.events.handoff import SQLiteEventOutbox
from backend.events.local_capacity import LOCAL_BATCH_SIZE
from test_api_security import auth
from test_event_ingestion import _credential, _db, _signed_headers
from test_outbox import _new_event


def test_local_capacity_bounds_ingestion_and_rotates_tenants(api_env, tmp_path, monkeypatch):
    import json

    client, token, database_path = api_env
    monkeypatch.setenv("SENTINEL_LOCAL_EVENT_CAPACITY", "1")
    url = "/api/v1/tenants/tenant_default/events"
    started = perf_counter()
    accepted, body, key, credential = _new_event(client, database_path, tmp_path)
    assert accepted.status_code == 202, accepted.text

    def submit(data):
        return client.post(url, content=data, headers=_signed_headers(
            credential["key_id"], key, "tenant_default", data,
        ))

    for count in range(1, LOCAL_BATCH_SIZE):
        event = json.loads(body)
        event["idempotency_key"] = f"local-capacity-{count}"
        response = submit(json.dumps(event).encode())
        assert response.status_code == 202, response.text
    print(f"LOCAL_CAPACITY accepted={LOCAL_BATCH_SIZE} wall_seconds={perf_counter() - started:.3f}")

    assert submit(body).json()["duplicate"] is True
    event["idempotency_key"] = "local-capacity-overflow"
    overflow = json.dumps(event).encode()
    blocked = submit(overflow)
    assert blocked.status_code == 429 and blocked.headers["Retry-After"] == "1"

    peer, peer_key = _credential(tmp_path, tenant_id="tenant_b")
    peer_accepted = client.post("/api/v1/tenants/tenant_b/events", content=body, headers=_signed_headers(
        peer["key_id"], peer_key, "tenant_b", body,
    ))
    assert peer_accepted.status_code == 202, peer_accepted.text
    now = datetime.now(UTC) + timedelta(seconds=2)
    with closing(_db(database_path)) as conn, transaction(conn):
        assert conn.execute(
            "SELECT count(*) FROM accepted_ingestion_usage WHERE tenant_id='tenant_default'"
        ).fetchone()[0] == LOCAL_BATCH_SIZE
        assert conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='event.ingestion.backpressure'"
        ).fetchone()[0] == 1
        for repo in (SQLiteEventOutbox(), CorrelationEventOutbox()):
            first, second = repo.claim_batch(conn, worker_id="local", now=now, limit=2)
            assert (first.tenant_id, second.tenant_id) == ("tenant_default", "tenant_b")
            for entry in (first, second):
                assert repo.complete(conn, tenant_id=entry.tenant_id, outbox_id=entry.outbox_id,
                                     lease_token=entry.lease_token, completed_at=now)
    assert submit(overflow).status_code == 202


def test_local_capacity_rejects_concurrent_queries_before_buffering(api_env, tmp_path, monkeypatch):
    from backend.events import api

    client, token, database_path = api_env
    monkeypatch.setenv("SENTINEL_LOCAL_EVENT_CAPACITY", "1")
    reading_body, release = Event(), Event()
    read_body = api._bounded_body

    async def held_body(request):
        reading_body.set()
        assert release.wait(5), "Test did not release the admitted request"
        return await read_body(request)

    monkeypatch.setattr(api, "_bounded_body", held_body)
    url = "/api/v1/tenants/tenant_default/events"
    headers = auth(token("subject-a"))
    with ThreadPoolExecutor(max_workers=1) as pool:
        admitted = pool.submit(_new_event, client, database_path, tmp_path)
        try:
            assert reading_body.wait(5)
            busy = client.get(url, headers=headers)
            assert busy.status_code == 429 and busy.headers["Retry-After"] == "1"
        finally:
            release.set()
        assert admitted.result()[0].status_code == 202
    assert client.get(url, headers=headers).status_code == 200
