"""W2.1 on real PostgreSQL with production roles: migrate as sentinel_owner,
run as the restricted sentinel_app, ingest through the signed collector path.

Proves: forced RLS isolates indicators per tenant; the app role cannot write
another tenant's rows, delete indicators, or change an indicator's value; and
signed ingestion (collector context) can read its own tenant's indicators so
the threat-intel rule fires, but never another tenant's.
"""
import sqlite3
import uuid
from types import SimpleNamespace

import pytest

pytest.importorskip("psycopg")
from psycopg import sql  # noqa: E402
from psycopg.conninfo import make_conninfo  # noqa: E402
from test_behavior_detection import Sender  # noqa: E402
from test_postgres_infrastructure import postgres_backend  # noqa: E402,F401

from backend.database import connection as db_connection  # noqa: E402
from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate  # noqa: E402
from backend.database.postgres import PostgresBackend, PostgresConfig  # noqa: E402
from backend.database.tenant_context import create_tenant_context_assertion  # noqa: E402
from backend.events.contracts import utc_now  # noqa: E402
from backend.threat_intel import service  # noqa: E402

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.postgresql]
RULE = "drl_sentinel_threat_intel_match"
SIGNER = "ti-test-signer"


@pytest.fixture
def restricted(api_env, postgres_backend, request, monkeypatch):  # noqa: F811
    schema_name = "w21_ti_" + uuid.uuid4().hex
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


def _principal(user, tenant):
    return SimpleNamespace(user_id=user, tenant_id=tenant,
                           permissions={"threat_intel:read", "threat_intel:manage"})


def test_rls_grants_and_collector_matching_on_postgres(restricted, api_env, tmp_path):
    app, bind = restricted
    client, _token, _ = api_env

    def tx(user="op_a", tenant="tenant_default"):
        bind(user, tenant)  # assertions are single-use (replay protection)
        return app.transaction()

    with tx() as conn:
        assert conn.execute("SELECT current_user").fetchone()[0] == "sentinel_app"
        service._upsert(conn, "tenant_default", [
            {"type": "ip", "value": "203.0.113.66", "verdict": "malicious", "confidence": 90}],
            "analyst", utc_now(), 30)
    with tx("op_b", "tenant_b") as conn:
        service._upsert(conn, "tenant_b", [
            {"type": "ip", "value": "198.51.100.99", "verdict": "malicious", "confidence": 90}],
            "analyst", utc_now(), 30)

    # Forced RLS: each tenant sees only its own indicators.
    bind("op_a", "tenant_default")
    listed = service.list_indicators(principal=_principal("op_a", "tenant_default"),
                                     indicator_type=None, query=None, status=None, limit=50, offset=0)
    assert [i["value"] for i in listed["items"]] == ["203.0.113.66"]
    with tx() as conn:
        assert conn.execute("SELECT count(*) FROM threat_indicators").fetchone()[0] == 1

    # The app role cannot write another tenant's rows, delete, or rewrite a value.
    with pytest.raises(sqlite3.DatabaseError), tx() as conn:
        service._upsert(conn, "tenant_b", [
            {"type": "ip", "value": "192.0.2.5", "verdict": "malicious", "confidence": 50}],
            "analyst", utc_now(), 30)
    # "WHERE false": privileges are checked before execution, so only the grant can refuse.
    for statement in ("DELETE FROM threat_indicators WHERE false",
                      "UPDATE threat_indicators SET value=value WHERE false",
                      "UPDATE threat_indicators SET tenant_id=tenant_id WHERE false",
                      "UPDATE threat_feed_runs SET status=status WHERE false"):
        with pytest.raises(sqlite3.DatabaseError, match="permission denied"), tx() as conn:
            conn.execute(statement)

    # Signed ingestion runs under the collector context: own indicator matches, peer's does not.
    bind("op_a", "tenant_default")
    sender = Sender(client, tmp_path)
    assert RULE in sender.send("Failed password for root from 203.0.113.66 port 4000 ssh2", 0)
    assert RULE not in sender.send("Failed password for root from 198.51.100.99 port 4001 ssh2", 5)
    with tx() as conn:
        alerts = conn.execute("SELECT severity FROM detection_alerts WHERE rule_id=?", (RULE,)).fetchall()
        errors = conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='detection.error'").fetchone()[0]
    assert [row["severity"] for row in alerts] == ["high"]
    assert errors == 0
