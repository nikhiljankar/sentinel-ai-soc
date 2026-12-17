"""H2b on real PostgreSQL with production roles: signed ingestion (collector context) reads
and applies tenant tuning but cannot change it; the app role cannot delete settings, rewrite
history or retarget an exception (permission-only probes with WHERE false).
"""
import json
import sqlite3
import uuid

import pytest

pytest.importorskip("psycopg")
from psycopg import sql
from psycopg.conninfo import make_conninfo
from test_behavior_detection import Sender
from test_postgres_infrastructure import postgres_backend  # noqa: F401 - pytest fixture

from backend.database import connection as db_connection
from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate
from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.database.tenant_context import create_tenant_context_assertion

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.postgresql]
SIGNER = "tune-test-signer"
BRUTE = "drl_sentinel_auth_bruteforce_source"
FAIL = "drl_sentinel_auth_login_failure"


@pytest.fixture
def restricted(api_env, postgres_backend, request, monkeypatch):  # noqa: F811
    schema_name = "h2b_tune_" + uuid.uuid4().hex
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION sentinel_owner").format(sql.Identifier(schema_name)))

    def drop():
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema_name)))
    request.addfinalizer(drop)

    def as_role(role):
        options = f"-c search_path={schema_name},public -c role={role}"
        return PostgresBackend(PostgresConfig(dsn=make_conninfo(postgres_backend.config.dsn, options=options)))

    owner = as_role("sentinel_owner")
    connection = owner.connect()
    try:
        assert connection.execute("SELECT current_user").fetchone()[0] == "sentinel_owner"
        connection.commit()
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Peer','active')")
        connection.execute("INSERT INTO tenant_context_keys(key_id,secret_hex) VALUES(?,?)", (SIGNER, "41" * 32))
        for user, tenant in (("op_a", "tenant_default"), ("op_b", "tenant_b")):
            connection.execute("INSERT INTO users(id,issuer,subject,email,status) VALUES(?,'t',?,?,'active')",
                               (user, user, f"{user}@example.test"))
            connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')",
                               (tenant, user))
        connection.commit()
    finally:
        connection.close()

    app = as_role("sentinel_app")
    monkeypatch.setattr(db_connection, "_backend", app)
    monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_KEY_ID", SIGNER)
    monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "41" * 32)

    def bind(user, tenant):
        db_connection.set_current_tenant_assertion(create_tenant_context_assertion(user, tenant))
    request.addfinalizer(lambda: db_connection.set_current_tenant(None))
    return app, bind


def test_tuning_applies_under_collector_context_and_is_protected(restricted, api_env, tmp_path):
    app, bind = restricted
    client, _token, _ = api_env

    def tx():
        bind("op_a", "tenant_default")
        return app.transaction()

    with tx() as conn:
        conn.execute("""INSERT INTO detection_rule_settings
            (tenant_id,rule_id,enabled,severity,revision,updated_by,updated_at,reason)
            VALUES('tenant_default',?,1,'low',1,'op_a','2026-01-01T00:00:00Z','test override')""", (FAIL,))
        conn.execute("""INSERT INTO detection_exceptions
            (tenant_id,exception_id,rule_id,field,match_type,value,reason,created_by,created_at,expires_at)
            VALUES('tenant_default',?,?,'source.ip','eq','203.0.113.77','authorised scanner','op_a',
                   '2026-01-01T00:00:00Z','2999-01-01T00:00:00Z')""", ("dex_" + uuid.uuid4().hex, BRUTE))
        conn.execute("""INSERT INTO detection_rule_setting_history
            (tenant_id,change_id,rule_id,revision,after_json,changed_by,changed_at,reason)
            VALUES('tenant_default','dtc_1',?,1,?,'op_a','2026-01-01T00:00:00Z','test override')""",
                     (FAIL, json.dumps({"severity": "low"})))

    bind("op_a", "tenant_default")
    sender = Sender(client, tmp_path)
    results = [sender.send(f"Failed password for root from 203.0.113.77 port {9000 + i} ssh2", i * 5) for i in range(5)]
    assert BRUTE not in results[-1]  # the collector read and applied the exception
    with tx() as conn:
        severities = [r["severity"] for r in conn.execute(
            "SELECT severity FROM detection_alerts WHERE rule_id=?", (FAIL,)).fetchall()]
        excepted = conn.execute("SELECT COUNT(*) FROM audit_events WHERE action='detection.excepted'").fetchone()[0]
        errors = conn.execute("SELECT COUNT(*) FROM audit_events WHERE action='detection.error'").fetchone()[0]
    assert severities == ["low"] * 5 and excepted == 1 and errors == 0

    for statement in ("DELETE FROM detection_rule_settings WHERE false",
                      "UPDATE detection_rule_settings SET tenant_id=tenant_id WHERE false",
                      "UPDATE detection_rule_setting_history SET reason=reason WHERE false",
                      "DELETE FROM detection_rule_setting_history WHERE false",
                      "UPDATE detection_exceptions SET value=value WHERE false",
                      "UPDATE detection_exceptions SET rule_id=rule_id WHERE false",
                      "DELETE FROM detection_exceptions WHERE false",
                      "UPDATE detection_tuning_requests SET change_json=change_json WHERE false",
                      "UPDATE detection_tuning_requests SET requested_by=requested_by WHERE false",
                      "DELETE FROM detection_tuning_requests WHERE false"):
        with pytest.raises(sqlite3.DatabaseError, match="permission denied"), tx() as conn:
            conn.execute(statement)
    with tx() as conn:  # the columns the API needs remain writable
        conn.execute("UPDATE detection_exceptions SET revoked_at=revoked_at WHERE false")
        conn.execute("UPDATE detection_rule_settings SET enabled=enabled WHERE false")
        conn.execute("UPDATE detection_tuning_requests SET status=status, decided_by=decided_by WHERE false")
