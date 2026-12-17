"""Real PostgreSQL row-level security checks (ADR-004).

Skipped unless an isolated PostgreSQL DSN (or the standard test container) is
available. These tests prove that tenant isolation is enforced by the database
for a non-owner runtime role, that an unset tenant context is fail-closed, and
that the table owner (migrations/seeding) is not forced into RLS.
"""
from __future__ import annotations

import sqlite3
import uuid

import pytest

try:
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
except ImportError:
    pytest.skip("optional psycopg client is not installed; install backend/requirements-infra.txt",
                allow_module_level=True)

from test_postgres_infrastructure import _postgres_dsn, postgres_backend  # noqa: F401

from backend.database.migrations import LATEST_SCHEMA_VERSION, _migration_14, migrate
from backend.database.migrations import tenant_rls_audit
from backend.database.postgres import PostgresBackend, PostgresConfig

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.postgresql]


def _seed(connection):
    connection.execute(
        "INSERT INTO tenants(id,name,status) VALUES('tenant_a','Tenant A','active')")
    connection.execute(
        "INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
    connection.execute(
        "INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) "
        "VALUES('tenant_a','asset_a','server','A host','active')")
    connection.execute(
        "INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) "
        "VALUES('tenant_b','asset_b','server','B host','active')")
    connection.execute(
        "INSERT INTO audit_events(tenant_id,id,actor_type,action,resource_type,outcome) "
        "VALUES('tenant_a','audit_a','system','test','asset','success')")
    connection.execute(
        "INSERT INTO audit_events(tenant_id,id,actor_type,action,resource_type,outcome) "
        "VALUES('tenant_b','audit_b','system','test','asset','success')")
    connection.commit()


def test_postgresql_rls_enforced_for_non_owner_role(postgres_backend):
    schema_name = "rls_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    role_name = "rls_app_" + uuid.uuid4().hex
    role = sql.Identifier(role_name)

    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    application_backend = PostgresBackend(PostgresConfig(dsn=schema_dsn))

    connection = application_backend.connect()
    try:
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        _seed(connection)
    finally:
        connection.close()

    # Owner (migrations/seeding) is not forced into RLS and sees every tenant.
    owner = application_backend.connect()
    try:
        assert owner.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 2
        assert owner.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 2
    finally:
        owner.close()

    try:
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(role))
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema, role))
            admin.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {} TO {}"
            ).format(schema, role))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION {}.sentinel_current_tenant_context() TO {}"
            ).format(schema, role))

        app = application_backend.connect()
        try:
            app.execute(sql.SQL("SET ROLE {}").format(role))

            # Fail-closed: no tenant context means no rows are visible.
            assert app.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0
            assert app.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0

            # Same-tenant context sees only that tenant's rows.
            with app.transaction():
                app.execute("SELECT set_config('app.current_tenant', %s, true)", ("tenant_a",))
                assert app.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0
                assert app.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0
                # Cross-tenant read is blocked by RLS.
                assert app.execute(
                    "SELECT COUNT(*) FROM assets WHERE tenant_id = %s",
                    ("tenant_b",),
                ).fetchone()[0] == 0

            # A different tenant context sees the other tenant only.
            with app.transaction():
                app.execute("SELECT set_config('app.current_tenant', %s, true)", ("tenant_b",))
                assert app.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0

            # Cross-tenant UPDATE and DELETE are blocked by the RLS USING clause.
            with app.transaction():
                app.execute("SELECT set_config('app.current_tenant', %s, true)", ("tenant_a",))
                updated = app.execute(
                    "UPDATE assets SET name = %s WHERE tenant_id = %s",
                    ("hijacked", "tenant_b"),
                )
                assert updated.rowcount == 0
                deleted = app.execute(
                    "DELETE FROM assets WHERE tenant_id = %s", ("tenant_b",))
                assert deleted.rowcount == 0

            # The owner confirms tenant_b's row was neither modified nor removed.
            owner = application_backend.connect()
            try:
                assert owner.execute(
                    "SELECT name FROM assets WHERE id = %s", ("asset_b",)
                ).fetchone()[0] == "B host"
                assert owner.execute(
                    "SELECT COUNT(*) FROM assets WHERE id = %s", ("asset_b",)
                ).fetchone()[0] == 1
            finally:
                owner.close()

            # WITH CHECK blocks writes that do not match the current tenant.
            with pytest.raises(sqlite3.DatabaseError):
                with app.transaction():
                    app.execute("SELECT set_config('app.current_tenant', %s, true)", ("tenant_a",))
                    app.execute(
                        "INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) "
                        "VALUES('tenant_b','asset_smuggled','server','Smuggled','active')")

            # The blocked write left no row behind.
            with app.transaction():
                app.execute("SELECT set_config('app.current_tenant', %s, true)", ("tenant_a",))
                assert app.execute(
                    "SELECT COUNT(*) FROM assets WHERE id = %s",
                    ("asset_smuggled",),
                ).fetchone()[0] == 0
        finally:
            app.close()
        print("REAL_INFRA POSTGRESQL rls=enabled non_owner_enforced fail_closed=pass "
              "cross_tenant_read=blocked cross_tenant_write=blocked owner_bypass=pass")
    finally:
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(role))


def test_v14_audit_detects_new_unprotected_tenant_table(postgres_backend):
    schema_name = "rls_audit_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(
        postgres_backend.config.dsn,
        options=f"-c search_path={schema_name},public",
    )
    isolated = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = isolated.connect()
    try:
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        connection.execute(
            "CREATE TABLE newly_created_tenant_table "
            "(tenant_id TEXT NOT NULL, id TEXT PRIMARY KEY)"
        )
        issues = tenant_rls_audit(connection)
        assert {"table": "newly_created_tenant_table", "issue": "rls_disabled"} in issues
        assert {"table": "newly_created_tenant_table", "issue": "rls_not_forced"} in issues
        assert {"table": "newly_created_tenant_table", "issue": "tenant_isolation_policy_missing"} in issues

        _migration_14(connection)
        issues = tenant_rls_audit(connection)
        assert not any(issue["table"] == "newly_created_tenant_table" for issue in issues)
    finally:
        connection.close()
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))

def test_bound_collector_metadata_is_installed_by_migration_and_fail_closed(postgres_backend):
    """Migration 27 owns the function ingestion calls (formerly a hand-run SQL file)."""
    schema_name = "collector_meta_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    application_backend = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = application_backend.connect()
    try:
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        definition = connection.execute(
            """SELECT p.prosecdef, p.proconfig::text,
                      has_function_privilege('sentinel_app', p.oid, 'EXECUTE'),
                      EXISTS (SELECT 1 FROM aclexplode(p.proacl) a
                              WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE p.proname = 'sentinel_bound_collector_metadata' AND n.nspname = %s""",
            (schema_name,),
        ).fetchone()
        assert definition is not None, "migration did not create the function"
        security_definer, config, app_can_execute, public_can_execute = definition
        assert security_definer is True
        assert "search_path=pg_catalog" in config and config.rstrip("}\"").endswith("pg_temp")
        assert app_can_execute is True
        assert public_can_execute is False
        connection.commit()
    finally:
        connection.close()

    app = application_backend.connect()
    try:
        app.execute("SET ROLE sentinel_app")
        # Without a verified collector bound to this transaction, nothing is exposed.
        with app.transaction():
            assert app.execute(
                "SELECT COUNT(*) FROM sentinel_bound_collector_metadata()"
            ).fetchone()[0] == 0
    finally:
        app.close()
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))
