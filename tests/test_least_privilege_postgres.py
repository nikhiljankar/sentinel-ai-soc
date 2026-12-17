"""H1 / G2.5 least privilege on real PostgreSQL with production roles.

After migration 30: append-only tables give sentinel_app no UPDATE, investigation
case state keeps exactly the three columns its upsert sets, outbox identity tables
are not writable by the app, and tables created later start with no privileges.
The case workflow (the one path that needs the kept column rights) still works.
"""
import uuid
from types import SimpleNamespace

import pytest

pytest.importorskip("psycopg")
from psycopg import sql
from psycopg.conninfo import make_conninfo
from test_postgres_infrastructure import postgres_backend  # noqa: F401 - pytest fixture

from backend.cases import service as cases
from backend.database import connection as db_connection
from backend.database.migrations import (
    _APPEND_ONLY_TABLES,
    LATEST_SCHEMA_VERSION,
    migrate,
)
from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.database.tenant_context import create_tenant_context_assertion

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.postgresql]
SIGNER = "lp-test-signer"


@pytest.fixture
def restricted(api_env, postgres_backend, request, monkeypatch):  # noqa: F811
    schema_name = "h1_lp_" + uuid.uuid4().hex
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


def test_least_privilege_after_migration_30(restricted, postgres_backend):  # noqa: F811
    app, bind = restricted
    with app.transaction() as conn:
        schema = conn.execute("SELECT current_schema()").fetchone()[0]

    def privilege(query, *args):
        with postgres_backend.transaction() as admin:
            return admin.execute(query, args).fetchone()[0]

    for table in _APPEND_ONLY_TABLES:
        assert not privilege("SELECT has_table_privilege('sentinel_app', ?, 'UPDATE')", f"{schema}.{table}"), table
        assert privilege("SELECT has_table_privilege('sentinel_app', ?, 'INSERT')", f"{schema}.{table}"), table
    state = f"{schema}.investigation_case_state"
    for column, allowed in (("status", True), ("revision", True), ("updated_at", True),
                            ("case_id", False), ("tenant_id", False)):
        assert privilege("SELECT has_column_privilege('sentinel_app', ?, ?, 'UPDATE')", state, column) is allowed, column
    for table in ("event_outbox_identities", "correlation_outbox_identities"):
        assert not privilege("SELECT has_table_privilege('sentinel_app', ?, 'INSERT')", f"{schema}.{table}"), table

    # Tables created by the owner from now on start with no app privileges.
    owner = PostgresBackend(PostgresConfig(dsn=make_conninfo(
        postgres_backend.config.dsn, options=f"-c search_path={schema},public -c role=sentinel_owner")))
    with owner.transaction() as conn:
        conn.execute("CREATE TABLE future_probe (id TEXT)")
    for kind in ("SELECT", "INSERT", "UPDATE"):
        assert not privilege("SELECT has_table_privilege('sentinel_app', ?, ?)", f"{schema}.future_probe", kind), kind

    # The case workflow still works as the restricted role (create, open, close).
    principal = SimpleNamespace(user_id="op_a", tenant_id="tenant_default",
                                permissions={"cases:create", "cases:read", "cases:transition"})
    bind("op_a", "tenant_default")
    draft = cases.create_draft(principal=principal, title="least privilege probe", request_id="r1", source_ip=None)
    revision = draft["revision"]
    for status in ("open", "closed"):
        bind("op_a", "tenant_default")
        changed = cases.transition_case(principal=principal, case_id=draft["case_id"], status=status,
                                        revision=revision, reason="probe", request_id="r2", source_ip=None)
        assert changed["status"] == status
        revision = changed["revision"]
