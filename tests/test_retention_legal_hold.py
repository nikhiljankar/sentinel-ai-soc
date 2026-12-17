import hashlib
import os
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import closing, contextmanager
from datetime import UTC, datetime

import pytest

from backend.database.connection import (
    SQLiteBackend,
    reset_current_tenant,
    set_current_tenant_assertion,
    transaction,
)
from backend.database.finding_repository import create_finding
from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate
from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.database.tenant_context import create_tenant_context_assertion
from backend.events.retention import (
    RetentionError, _retention_action, apply_retention, inspect_evidence_protection, set_legal_hold,
)
from backend.identity.auth import Principal
from test_api_security import auth
from test_correlation import _seed_workload_and_event

TENANT = "tenant_default"
ADMIN = Principal("retention_admin", TENANT, "", "", frozenset({"tenant:manage"}), "", "")
READER = Principal("retention_reader", TENANT, "", "", frozenset(), "", "")
SIGNING_ENV = {
    "SENTINEL_TENANT_CONTEXT_KEY_ID": "retention-test",
    "SENTINEL_TENANT_CONTEXT_SECRET_HEX": "24" * 32,
}


def _payload(conn, tenant, evidence, *, date="2000-01-01", held=0):
    conn.execute(
        """INSERT INTO raw_event_payloads
           (tenant_id,evidence_id,body,sha256,collected_at,retention_class,legal_hold)
           VALUES(?,?,?,?,?,'security_telemetry_default',?)""",
        (tenant, evidence, b"original", hashlib.sha256(b"original").hexdigest(), date, held),
    )


def _seed(conn):
    conn.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
    for principal, role in ((ADMIN, "tenant_admin"), (READER, "read_only")):
        conn.execute(
            "INSERT INTO users(id,issuer,subject,email,status) VALUES(?,'issuer',?,?,'active')",
            (principal.user_id, principal.user_id, principal.user_id + "@example.test"),
        )
        conn.execute(
            "INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')",
            (TENANT, principal.user_id),
        )
        conn.execute("""INSERT INTO membership_role_grants
            (id,tenant_id,user_id,role_id,source_kind,source_key,granted_by)
            VALUES(?,?,?,?,'administrator',?,?)""",
            (principal.user_id, TENANT, principal.user_id, "role_default_" + role,
             principal.user_id, ADMIN.user_id),
        )
    for name in ("held", "eligible", "rollback", "race"):
        _payload(conn, TENANT, name)
    _payload(conn, TENANT, "legacy", held=1)
    _payload(conn, TENANT, "fresh", date="9999-01-01")
    _payload(conn, "tenant_b", "eligible")


@pytest.fixture(params=[
    "sqlite", pytest.param("postgresql", marks=[pytest.mark.postgresql, pytest.mark.real_infrastructure]),
])
def retention_database(request, tmp_path, monkeypatch):
    postgresql = request.param == "postgresql"
    if postgresql:
        pytest.importorskip("psycopg")
        from pg_safety import require_disposable
        from psycopg import sql
        from psycopg.conninfo import make_conninfo

        dsn = require_disposable(os.environ.get("SENTINEL_POSTGRES_DSN"))
        if not dsn:
            pytest.skip("isolated PostgreSQL DSN required")
        admin = PostgresBackend(PostgresConfig(dsn=dsn))
        schema = "retention_" + uuid.uuid4().hex
        owner_user = os.environ.get("SENTINEL_RETENTION_TEST_OWNER_USER")
        with admin.transaction() as conn:
            if owner_user:
                conn.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION {}").format(
                    sql.Identifier(schema), sql.Identifier(owner_user),
                ))
            else:
                conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        backend = PostgresBackend(PostgresConfig(dsn=make_conninfo(
            dsn, options=f"-c search_path={schema},public",
        )))
        migration_backend = (
            PostgresBackend(PostgresConfig(dsn=make_conninfo(backend.config.dsn, user=owner_user)))
            if owner_user else backend
        )
        runtime_user = os.environ.get("SENTINEL_RETENTION_TEST_RUNTIME_USER")
        runtime_backend = (
            PostgresBackend(PostgresConfig(dsn=make_conninfo(backend.config.dsn, user=runtime_user)))
            if runtime_user else backend
        )
    else:
        backend = SQLiteBackend(lambda: tmp_path / "retention.sqlite")
        migration_backend = runtime_backend = backend

    import test_correlation
    monkeypatch.setattr(test_correlation, "utc_now", lambda: datetime(2000, 1, 1, tzinfo=UTC))
    try:
        with closing(migration_backend.connect()) as conn:
            assert migrate(conn) == LATEST_SCHEMA_VERSION
        with closing(backend.connect()) as conn:
            with transaction(conn):
                _seed(conn)
                if postgresql:
                    conn.execute("INSERT INTO tenant_context_keys(key_id,secret_hex) VALUES(?,?)",
                                 tuple(SIGNING_ENV.values()))
                _seed_workload_and_event(conn)
        @contextmanager
        def runtime(principal=ADMIN):
            token = None
            with closing(runtime_backend.connect()) as conn:
                if postgresql:
                    if not runtime_user:
                        conn.execute("SET ROLE sentinel_app")
                        conn.commit()
                    assert conn.execute("SELECT current_user").fetchone()[0] == "sentinel_app"
                    conn.commit()
                    token = set_current_tenant_assertion(create_tenant_context_assertion(
                        principal.user_id, principal.tenant_id, SIGNING_ENV,
                    ))
                try:
                    yield conn
                finally:
                    if token is not None:
                        reset_current_tenant(token)
        yield backend, runtime, postgresql
    finally:
        if postgresql:
            with admin.transaction() as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_retention_authorization_expiry_and_immutable_audit(retention_database):
    backend, runtime, postgresql = retention_database
    with runtime(READER) as conn:
        with pytest.raises(RetentionError, match="authorization"):
            set_legal_hold(tenant_id=TENANT, evidence_id="held", principal=READER, connection=conn)
        if postgresql:
            with pytest.raises(sqlite3.DatabaseError, match="authorization"):
                with transaction(conn):
                    conn.execute("SELECT sentinel_retention_action(?,?,'set',NULL,NULL)",
                                 (TENANT, "held"))
    with runtime() as conn:
        with pytest.raises(RetentionError, match="authorization"):
            apply_retention(tenant_id="tenant_b", principal=ADMIN, connection=conn)
        if postgresql:
            with pytest.raises(sqlite3.DatabaseError, match="authorization"):
                with transaction(conn):
                    conn.execute("SELECT sentinel_retention_action('tenant_b','eligible','expired',NULL,NULL)")
        assert set_legal_hold(tenant_id=TENANT, evidence_id="held", principal=ADMIN,
                              connection=conn)["legal_hold"]
        assert apply_retention(tenant_id=TENANT, principal=ADMIN, connection=conn) == {
            "deleted_evidence": 4, "deleted_events": 1, "audited": 4,
        }
        assert not set_legal_hold(tenant_id=TENANT, evidence_id="held", hold=False,
                                  principal=ADMIN, connection=conn)["legal_hold"]
        assert apply_retention(tenant_id=TENANT, principal=ADMIN, connection=conn)["deleted_evidence"] == 1
        for sql in (
            "DELETE FROM raw_event_payloads WHERE evidence_id='legacy'",
            "UPDATE raw_event_payloads SET legal_hold=0 WHERE evidence_id='legacy'",
            "INSERT INTO evidence_legal_holds VALUES('tenant_default','legacy',0)",
            "DELETE FROM audit_events WHERE action LIKE 'retention.%'",
            "UPDATE audit_events SET reason='rewritten' WHERE action LIKE 'retention.%'",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                with transaction(conn):
                    conn.execute(sql)

    with closing(backend.connect()) as conn:
        assert {tuple(row) for row in conn.execute(
            "SELECT tenant_id,evidence_id FROM raw_event_payloads"
        )} == {(TENANT, "fresh"), (TENANT, "legacy"), ("tenant_b", "eligible")}
        assert {tuple(row) for row in conn.execute(
            "SELECT legal_hold,body FROM raw_event_payloads WHERE evidence_id='legacy'"
        )} == {(1, b"original")}
        assert {row[0] for row in conn.execute(
            "SELECT action FROM audit_events WHERE resource_id='held'"
        )} == {"retention.legal_hold.set", "retention.legal_hold.released", "retention.evidence.expired"}


def test_retention_rollback_and_concurrent_hold(retention_database):
    backend, runtime, _ = retention_database
    with runtime() as conn, pytest.raises(RuntimeError, match="rollback"):
        with transaction(conn):
            assert _retention_action(conn, TENANT, "rollback", "expired", ADMIN, None, None) == 0
            raise RuntimeError("rollback")
    with closing(backend.connect()) as conn:
        assert conn.execute("SELECT 1 FROM raw_event_payloads WHERE evidence_id='rollback'").fetchone()
        assert not conn.execute("SELECT 1 FROM audit_events WHERE resource_id='rollback'").fetchone()

    attempting = threading.Event()

    def expire():
        with runtime() as conn:
            attempting.set()
            with transaction(conn):
                return _retention_action(conn, TENANT, "race", "expired", ADMIN, None, None)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with runtime() as conn, transaction(conn):
            assert _retention_action(conn, TENANT, "race", "set", ADMIN, None, None) == 0
            pending = pool.submit(expire)
            assert attempting.wait(timeout=5)
            with pytest.raises(TimeoutError):
                pending.result(timeout=0.15)
        assert pending.result(timeout=10) == -1
    with closing(backend.connect()) as conn:
        assert conn.execute("SELECT 1 FROM raw_event_payloads WHERE evidence_id='race'").fetchone()
        assert {row[0] for row in conn.execute(
            "SELECT action FROM audit_events WHERE resource_id='race'"
        )} == {"retention.legal_hold.set"}


def test_retention_preserves_linked_evidence(retention_database):
    backend, runtime, _ = retention_database
    with runtime() as conn, transaction(conn):
        create_finding(
            tenant_id=TENANT, finding_type="test", source={
                "producer": "test", "detector": "test", "version": "1",
            },
            summary="Evidence retained by a finding", severity={"level": "low"},
            idempotency_key="retention-test",
            evidence_refs=[{"kind": "evidence", "id": "eligible", "role": "supporting"}],
            rationale={}, connection=conn,
        )
        conn.execute("""INSERT INTO event_outbox(
            tenant_id,outbox_id,event_id,schema_version,canonical_payload_ref,canonical_event_json,
            status,created_at,available_at)
            SELECT tenant_id,'retention-test-outbox',event_id,'1.0.0',event_id,'{}','pending',
                   ingested_at,ingested_at
            FROM security_events WHERE tenant_id=? AND raw_payload_ref='evd_test'""", (TENANT,))
    with runtime() as conn:
        assert apply_retention(tenant_id=TENANT, principal=ADMIN, connection=conn) == {
            "deleted_evidence": 3, "deleted_events": 0, "audited": 3,
        }
    with closing(backend.connect()) as conn:
        assert conn.execute("""SELECT 1 FROM event_outbox o
            JOIN security_events e ON e.tenant_id=o.tenant_id AND e.event_id=o.event_id
            JOIN raw_event_payloads r ON r.tenant_id=e.tenant_id AND r.evidence_id=e.raw_payload_ref
            WHERE o.outbox_id='retention-test-outbox'""").fetchone()
        assert conn.execute("""SELECT 1 FROM raw_event_payloads
            WHERE tenant_id=? AND evidence_id='eligible'""", (TENANT,)).fetchone()


def test_closed_correlation_groups_still_protect_evidence(retention_database):
    from backend.correlation import service as correlation
    from test_correlation import _canonical_event, _seed_rule_version

    _, runtime, _ = retention_database
    with runtime() as conn:
        with transaction(conn):
            event_id = conn.execute(
                "SELECT event_id FROM security_events WHERE tenant_id=? AND raw_payload_ref='evd_test'",
                (TENANT,),
            ).fetchone()[0]
            _seed_rule_version(conn)
            event = _canonical_event(event_id=event_id)
            arguments = dict(event=event, ingestion_id="test", raw_payload_ref="evd_test",
                             request_id=None, source_ip=None)
            assert correlation.correlate_event(conn, **arguments)["members_added"] == 1
            assert correlation.correlate_event(conn, **arguments)["members_added"] == 0
            group_id = conn.execute(
                "SELECT group_id FROM correlation_group_members WHERE tenant_id=? AND event_id=?",
                (TENANT, event_id),
            ).fetchone()[0]
        inspect = dict(tenant_id=TENANT, principal=ADMIN, evidence_id="evd_test", connection=conn)
        assert inspect_evidence_protection(**inspect)["protection_reasons"] == ["open_correlation_group"]
        with transaction(conn):
            correlation.close_group(conn, tenant_id=TENANT, group_id=group_id,
                                    actor_id=ADMIN.user_id, reason="Investigation closed")
            assert not correlation.add_member(conn, tenant_id=TENANT, group_id=group_id,
                                              event_id="late-event", ingested_at="2000-01-01")
        assert inspect_evidence_protection(**inspect)["protection_reasons"] == ["closed_correlation_group"]
        assert apply_retention(tenant_id=TENANT, principal=ADMIN, connection=conn)["deleted_events"] == 0
        with pytest.raises(RetentionError, match="authorization"):
            inspect_evidence_protection(**(inspect | {"tenant_id": "tenant_b"}))


def test_retention_routes_enforce_permissions_and_tenant_scope(api_env):
    client, token, database = api_env
    with closing(sqlite3.connect(database)) as conn, conn:
        _payload(conn, TENANT, "route-test")
    route = f"/api/v1/tenants/{TENANT}/events/retention/evidence/route-test/legal-hold"
    assert client.request("PUT", route, json={"hold": True}, headers=auth(token("subject-ro"))).status_code == 403
    other = route.replace(TENANT, "tenant_b")
    assert client.request("PUT", other, json={"hold": True}, headers=auth(token("subject-a"))).status_code == 404
    response = client.request("PUT", route, json={"hold": True}, headers=auth(token("subject-a")))
    assert response.status_code == 200, response.text
    assert response.json()["legal_hold"] is True
    protection = route.replace("legal-hold", "protection")
    assert client.get(protection, headers=auth(token("subject-ro"))).status_code == 403
    assert client.get(protection, headers=auth(token("subject-a"))).json() == {
        "evidence_id": "route-test", "protection_reasons": ["legal_hold"],
    }
    response = client.post(f"/api/v1/tenants/{TENANT}/events/retention/expire",
                           headers=auth(token("subject-a")))
    assert response.status_code == 200, response.text
    assert response.json()["deleted_evidence"] == 0
