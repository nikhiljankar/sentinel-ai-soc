from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from backend.database.connection import transaction
from backend.events import outbox_health
from backend.events.contracts import utc_text
from backend.events.errors import EventServiceError
from test_api_security import auth
from test_correlation import _canonical_event
from test_outbox import _new_event
from test_outbox_archive import QUEUES
from test_retention_legal_hold import ADMIN, READER, TENANT, retention_database


def test_health_tracks_claim_and_retry_boundaries(retention_database, monkeypatch):
    _, runtime, _ = retention_database
    now = datetime.now(UTC) + timedelta(seconds=2)
    observed = now
    monkeypatch.setattr(outbox_health, "utc_now", lambda: observed)

    def snapshot():
        with runtime() as connection:
            return outbox_health.inspect_outbox_health(tenant_id=TENANT, principal=ADMIN, connection=connection)

    def expect_counts(field, count):
        health = snapshot()
        assert health["observed_at"] == utc_text(observed)
        for queue in QUEUES:
            assert health[queue][field] == count
        return health

    expect_counts("ready", 0)
    with runtime() as connection:
        with transaction(connection):
            event_id = connection.execute("SELECT event_id FROM security_events WHERE tenant_id=?", (TENANT,)).fetchone()[0]
            event = _canonical_event(event_id=event_id)
            for repo in QUEUES.values():
                repo.enqueue(connection, event)
    health = expect_counts("ready", 1)
    assert all(health[queue]["oldest_claimable_created_at"] for queue in QUEUES)

    with runtime() as connection:
        with transaction(connection):
            for repo in QUEUES.values():
                assert len(repo.claim_batch(connection, worker_id="health-test", now=now, lease_seconds=1)) == 1
    expect_counts("leased", 1)
    observed = now + timedelta(seconds=1)
    expect_counts("expired_leases", 1)

    retry_at = observed + timedelta(seconds=5)
    with runtime() as connection:
        with transaction(connection):
            for repo in QUEUES.values():
                lease, = repo.claim_batch(connection, worker_id="health-recovery", now=observed)
                assert repo.retry(connection, tenant_id=TENANT, outbox_id=lease.outbox_id,
                                  lease_token=lease.lease_token, retry_at=retry_at, safe_error="test")
    health = expect_counts("scheduled", 1)
    assert all(health[queue]["oldest_claimable_created_at"] is None for queue in QUEUES)
    observed = retry_at
    expect_counts("ready", 1)

    with runtime() as connection:
        with transaction(connection):
            event_repo, correlation_repo = QUEUES.values()
            lease, = event_repo.claim_batch(connection, worker_id="health-test", now=observed)
            assert event_repo.complete(connection, tenant_id=TENANT, outbox_id=lease.outbox_id,
                                       lease_token=lease.lease_token, completed_at=observed)
            lease, = correlation_repo.claim_batch(connection, worker_id="health-test", now=observed)
            assert correlation_repo.dead_letter(connection, tenant_id=TENANT, outbox_id=lease.outbox_id,
                                                lease_token=lease.lease_token, failed_at=observed, safe_error="test")
    health = expect_counts("ready", 0)
    assert health["event_outbox"]["dead_letter"] == 0
    assert health["correlation_outbox"]["dead_letter"] == 1

    with runtime(READER) as connection:
        with pytest.raises(EventServiceError) as denied:
            outbox_health.inspect_outbox_health(
                tenant_id=TENANT, principal=replace(READER, permissions=ADMIN.permissions), connection=connection,
            )
        assert denied.value.status_code == 403


def test_outbox_health_api_is_tenant_scoped(api_env, tmp_path):
    client, token, database_path = api_env
    event, *_ = _new_event(client, database_path, tmp_path)
    assert event.status_code == 202, event.text
    own_url = "/api/v1/tenants/tenant_default/events/outbox/health"
    peer_url = own_url.replace("tenant_default", "tenant_b")
    reviewer = auth(token("subject-a"))
    peer = auth(token("subject-b"), tenant="tenant_b")
    assert client.get(own_url, headers=reviewer).json()["event_outbox"]["ready"] == 1
    assert client.get(peer_url, headers=peer).json()["event_outbox"]["ready"] == 0
    assert client.get(own_url, headers=peer).status_code == 404
    assert client.get(own_url, headers=auth(token("subject-ro"))).status_code == 403
