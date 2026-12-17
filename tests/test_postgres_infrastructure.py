"""Real PostgreSQL adapter checks; skipped unless the isolated DSN is supplied."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import time
import uuid
from urllib.parse import quote

import pytest

try:
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
except ImportError:
    pytest.skip("optional psycopg client is not installed; install backend/requirements-infra.txt",
                allow_module_level=True)

from datetime import UTC

from pg_safety import require_disposable
from test_api_security import auth
from test_outbox import _new_event

from backend.database import connection as db_connection
from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate
from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.events.service import signing_message
from backend.events.synthetic import build_synthetic_event

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.postgresql]


TEST_CONTAINER = "sentinel-test-postgres"  # disposable; see tools/ops/test_postgres.sh


def _postgres_dsn():
    return require_disposable(_resolve_postgres_dsn())


def _resolve_postgres_dsn():
    configured = os.environ.get("SENTINEL_POSTGRES_DSN", "").strip()
    if configured:
        return configured
    podman = shutil.which("podman")
    # Never auto-detect the live container: only the disposable test container.
    container = os.environ.get("SENTINEL_POSTGRES_CONTAINER", TEST_CONTAINER)
    if not podman:
        pytest.skip("SENTINEL_POSTGRES_DSN is unset and podman is unavailable for container detection")
    state = subprocess.run([podman, "inspect", "--format", "{{.State.Running}}", container],
                           capture_output=True, text=True, timeout=10, check=False)
    if state.returncode or state.stdout.strip().lower() != "true":
        pytest.skip(f"PostgreSQL unavailable: run tools/ops/test_postgres.sh up (container {container!r})")

    def container_env(name):
        result = subprocess.run([podman, "exec", container, "printenv", name],
                                capture_output=True, text=True, timeout=10, check=False)
        return result.stdout.rstrip("\n") if result.returncode == 0 else ""

    user, database, password = (container_env(key) for key in
                                ("POSTGRES_USER", "POSTGRES_DB", "POSTGRES_PASSWORD"))
    if not (user and database and password):
        pytest.skip(f"PostgreSQL container {container!r} has no complete POSTGRES_* credentials")
    host = os.environ.get("SENTINEL_POSTGRES_HOST", "127.0.0.1")
    port = os.environ.get("SENTINEL_POSTGRES_PORT", "55433")
    return f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{quote(database, safe='')}"


@pytest.fixture(scope="module")
def postgres_backend():
    dsn = _postgres_dsn()
    backend = PostgresBackend(PostgresConfig(dsn=dsn))
    try:
        connection = backend.connect()
    except psycopg.OperationalError as exc:
        pytest.skip(f"configured PostgreSQL is unavailable: {type(exc).__name__}: {exc}")
    try:
        version = connection.execute("SELECT version()").fetchone()[0]
        print(f"REAL_INFRA POSTGRESQL connected version={version}")
    finally:
        connection.close()
    return backend


def test_postgres_connection_transactions_parameters_and_tenant_isolation(postgres_backend):
    backend = postgres_backend
    schema_name = "batch10_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    tenants = sql.Identifier(schema_name, "tenants")
    memberships = sql.Identifier(schema_name, "tenant_memberships")
    json_probe = sql.Identifier(schema_name, "json_probe")

    with backend.transaction() as connection:
        connection.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
        connection.execute(sql.SQL("""
            CREATE TABLE {} (
                tenant_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """).format(tenants))
        connection.execute(sql.SQL("""
            CREATE TABLE {} (
                tenant_id TEXT NOT NULL REFERENCES {}(tenant_id),
                member_id TEXT NOT NULL,
                PRIMARY KEY (tenant_id, member_id)
            )
        """).format(memberships, tenants))
        connection.execute(sql.SQL("CREATE TABLE {} (details_json TEXT NOT NULL)").format(json_probe))
        connection.execute(
            sql.SQL("INSERT INTO {} (tenant_id, display_name) VALUES (%s, %s)").format(tenants),
            ("tenant-a", "Alpha"),
        )
        connection.execute(
            sql.SQL("INSERT INTO {} (tenant_id, display_name, active) VALUES (%s, %s, %s)").format(tenants),
            ("tenant-b", "Beta", False),
        )
        connection.execute(sql.SQL("INSERT INTO {} (details_json) VALUES (%s)").format(json_probe),
                           ('{"nonce":"json-extract-test"}',))
        connection.execute(
            sql.SQL("INSERT INTO {} (tenant_id, member_id) VALUES (%s, %s)").format(memberships),
            ("tenant-a", "member-a"),
        )

    # A fresh connection proves commit durability and parameter binding.
    connection = backend.connect()
    try:
        connection.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema_name)))
        table_columns = connection.execute("PRAGMA table_info(tenants)").fetchall()
        assert {row["name"] for row in table_columns} >= {"tenant_id", "active"}
        assert next(row["pk"] for row in table_columns if row["name"] == "tenant_id") == 1
        rows = connection.execute(
            sql.SQL("SELECT tenant_id, display_name, active FROM {} WHERE tenant_id = %s").format(tenants),
            ("tenant-a",),
        ).fetchall()
        assert [(row["tenant_id"], row["display_name"], row["active"]) for row in rows] == [
            ("tenant-a", "Alpha", True)
        ]
        assert connection.execute("SELECT active FROM tenants WHERE tenant_id=?", ("tenant-b",)).fetchone()[0] is False
        assert connection.execute(
            "SELECT json_extract(details_json,'$.nonce') FROM json_probe"
        ).fetchone()[0] == "json-extract-test"
        # Existing SQLite repositories use both column-name and numeric lookup.
        assert rows[0][0] == "tenant-a"
    finally:
        connection.close()

    try:
        with backend.transaction() as connection:
            connection.execute(
                sql.SQL("INSERT INTO {} (tenant_id, display_name) VALUES (%s, %s)").format(tenants),
                ("tenant-rollback", "Rollback"),
            )
            raise RuntimeError("controlled rollback")
    except RuntimeError as exc:
        assert str(exc) == "controlled rollback"

    connection = backend.connect()
    try:
        assert connection.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE tenant_id = %s").format(tenants),
            ("tenant-rollback",),
        ).fetchone()[0] == 0
        assert connection.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE tenant_id = %s").format(memberships),
            ("tenant-b",),
        ).fetchone()[0] == 0
    finally:
        connection.close()

    with backend.transaction() as connection:
        connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))
    print("REAL_INFRA POSTGRESQL persistence=commit rollback=pass parameters=pass tenant_isolation=pass foreign_key=pass")


def test_postgresql_fresh_application_migrations(postgres_backend):
    schema_name = "batch11_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    isolated = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = isolated.connect()
    try:
        assert not connection.table_exists("schema_migrations")
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        versions = [row[0] for row in connection.execute(
            "SELECT version FROM schema_migrations ORDER BY version").fetchall()]
        assert versions == list(range(1, LATEST_SCHEMA_VERSION + 1))
        assert connection.table_exists("tenants")
        assert connection.table_exists("security_events")
        assert connection.table_exists("event_outbox")
        assert connection.table_exists("detection_alerts")
        assert connection.table_exists("findings")
        assert connection.table_exists("finding_transitions")
        assert connection.table_exists("detection_alert_findings")
        assert connection.execute(
            """SELECT EXISTS (
                 SELECT 1 FROM pg_trigger t
                 JOIN pg_class c ON c.oid=t.tgrelid
                 WHERE t.tgname='finding_status_guard'
                   AND c.relname='findings' AND NOT t.tgisinternal
               )"""
        ).fetchone()[0] is True
        default_roles = {row[0] for row in connection.execute(
            "SELECT name FROM roles WHERE tenant_id='tenant_default'"
        ).fetchall()}
        assert default_roles == {
            "asset_manager", "incident_reviewer", "read_only", "security_analyst", "tenant_admin",
        }
        guard_definition = connection.execute(
            "SELECT pg_get_functiondef('finding_status_guard_fn()'::regprocedure)"
        ).fetchone()[0]
        assert "membership_role_grants" in guard_definition
        assert "revoked_at IS NULL" in guard_definition
        assert "membership_roles" not in guard_definition
        connection.commit()
        print("REAL_INFRA POSTGRESQL migrations=1..11 fresh_schema=pass idempotent=pass "
              "tables=tenants,security_events,event_outbox,detection_alerts")
    finally:
        connection.close()
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))


@pytest.mark.parametrize("resume_from", (3, 7, 9))
def test_postgresql_migration_upgrade_and_idempotency(postgres_backend, resume_from):
    schema_name = f"batch11_resume{resume_from}_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    isolated = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = isolated.connect()
    try:
        connection.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, "
            "applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        from backend.database import migrations

        migration_functions = (
            migrations._migration_1, migrations._migration_2, migrations._migration_3,
            migrations._migration_4, migrations._migration_5, migrations._migration_6,
            migrations._migration_7, migrations._migration_8, migrations._migration_9,
        )
        for version, migration in enumerate(migration_functions[:resume_from], start=1):
            with isolated.transaction(connection):
                migration(connection)
                connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        applied = migrate(connection)
        assert applied == LATEST_SCHEMA_VERSION
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        versions = [row[0] for row in connection.execute(
            "SELECT version FROM schema_migrations ORDER BY version").fetchall()]
        assert versions == list(range(1, LATEST_SCHEMA_VERSION + 1))
        print(f"REAL_INFRA POSTGRESQL migration_resume={resume_from + 1}..11 idempotent=pass")
    finally:
        connection.close()
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))


def test_postgresql_finding_status_guard_uses_active_tenant_grants(
        postgres_backend, api_env, tmp_path, monkeypatch):
    client, token, _ = api_env
    schema_name = "batch13_finding_grants_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    application_backend = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = application_backend.connect()
    try:
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        connection.execute(
            "INSERT INTO tenant_context_keys(key_id,secret_hex,active) "
            "VALUES('test-assertion-key',?,TRUE)",
            ("11" * 32,),
        )
        monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_KEY_ID", "test-assertion-key")
        monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "11" * 32)
        connection.execute(
            "INSERT INTO users(id,issuer,subject,email,status) "
            "VALUES('grant_user','https://issuer.test','subject-a','grant@test','active')")
        connection.execute(
            "INSERT INTO tenant_memberships(tenant_id,user_id,status) "
            "VALUES('tenant_default','grant_user','active')")
        connection.execute(
            """INSERT INTO provider_connections
               (id,tenant_id,name,issuer,jwks_url,audience,status,approved_by,approved_at,created_by)
               VALUES('grant_provider','tenant_default','Grant test provider',
                      'https://issuer.test','https://issuer.test/jwks','sentinel-api',
                      'active','grant_user',CURRENT_TIMESTAMP,'grant_user')""")
        connection.execute(
            """INSERT INTO external_identities
               (id,tenant_id,provider_connection_id,subject,user_id,linked_by,link_method,status)
               VALUES('grant_identity','tenant_default','grant_provider','subject-a',
                      'grant_user','grant_user','verified_flow','active')""")
        connection.execute(
            """INSERT INTO membership_role_grants
               (id,tenant_id,user_id,role_id,source_kind,source_key,granted_by)
               VALUES('grant_default','tenant_default','grant_user',
                      'role_default_tenant_admin','administrator','v10:default','grant_user')""")
        connection.execute(
            "INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
        connection.execute(
            "INSERT INTO roles(id,tenant_id,name) VALUES('role_b_admin','tenant_b','tenant_admin')")
        connection.execute(
            """INSERT INTO role_permissions(role_id,permission_code)
               SELECT 'role_b_admin',permission_code FROM role_permissions
               WHERE role_id='role_default_tenant_admin'""")
        connection.execute(
            "INSERT INTO tenant_memberships(tenant_id,user_id,status) "
            "VALUES('tenant_b','grant_user','active')")
        connection.commit()
    finally:
        connection.close()

    monkeypatch.setattr(db_connection, "_backend", application_backend)
    try:
        response, _, _, _ = _new_event(client, None, tmp_path,
                                       idempotency_key="postgres-v10-grant-only")
        assert response.status_code == 202, response.text
        headers = {"Authorization": f"Bearer {token('subject-a')}",
                   "X-Tenant-ID": "tenant_default"}
        findings = client.get("/api/v1/tenants/tenant_default/findings", headers=headers)
        assert findings.status_code == 200, findings.text
        finding_id = findings.json()[0]["finding_id"]
        path = f"/api/v1/tenants/tenant_default/findings/{finding_id}"

        # No legacy role row exists: the active current grant authorizes normal
        # transitions and explicit resolved-to-active reopening.
        for endpoint, payload, expected in (
            ("/transitions", {"to_status": "active", "reason": "analyst review"}, "active"),
            ("/transitions", {"to_status": "resolved", "reason": "analyst resolution"}, "resolved"),
            ("/reopen", {"reason": "explicit analyst reopen"}, "active"),
        ):
            changed = client.post(path + endpoint, headers=headers, json=payload)
            assert changed.status_code == 200, changed.text
            assert changed.json()["status"] == expected

        connection = application_backend.connect()
        try:
            assert connection.execute(
                "SELECT COUNT(*) FROM membership_roles WHERE tenant_id='tenant_default' "
                "AND user_id='grant_user'"
            ).fetchone()[0] == 0
            connection.execute(
                """INSERT INTO membership_roles(tenant_id,user_id,role_id)
                   VALUES('tenant_default','grant_user','role_default_tenant_admin')""")
            connection.execute(
                """UPDATE membership_role_grants SET revoked_at='2026-01-01T00:00:00Z',
                   revoked_by='grant_user',revoke_reason='test revocation'
                   WHERE id='grant_default'""")
            connection.execute(
                """INSERT INTO membership_role_grants
                   (id,tenant_id,user_id,role_id,source_kind,source_key)
                   VALUES('grant_other_tenant','tenant_b','grant_user','role_b_admin',
                          'administrator','v10:tenant-b')""")
            connection.commit()
            before = connection.execute(
                "SELECT status,status_changed_at FROM findings "
                "WHERE tenant_id='tenant_default' AND finding_id=?", (finding_id,),
            ).fetchone()
            transition_count = connection.execute(
                "SELECT COUNT(*) FROM finding_transitions WHERE tenant_id='tenant_default' "
                "AND finding_id=?", (finding_id,),
            ).fetchone()[0]
            finding_audit_count = connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' "
                "AND resource_type='finding' AND resource_id=? "
                "AND action IN ('finding.transitioned','finding.reopened')", (finding_id,),
            ).fetchone()[0]
        finally:
            connection.close()

        denied = client.post(path + "/transitions", headers=headers,
                             json={"to_status": "resolved", "reason": "revoked user"})
        assert denied.status_code == 403

        # Even with matching history/audit rows, a stale legacy role and a
        # separate-tenant grant cannot satisfy the database status guard.
        connection = application_backend.connect()
        try:
            stamp = "2099-01-01T00:00:00Z"
            for suffix in ("stale", "cross"):
                if suffix == "cross":
                    connection.execute(
                        "DELETE FROM membership_roles WHERE tenant_id='tenant_default' "
                        "AND user_id='grant_user'")
                request_id = "req_v10_" + suffix
                with pytest.raises(sqlite3.IntegrityError):
                    with connection.transaction():
                        connection.execute(
                            """INSERT INTO finding_transitions
                               (tenant_id,transition_id,finding_id,from_status,to_status,
                                actor_type,actor_id,reason,authorization_ref,occurred_at)
                               VALUES('tenant_default',?,?, 'active','resolved','user',
                                      'grant_user','forged review',?,?)""",
                            ("ftr_v10_" + suffix, finding_id, request_id, stamp),
                        )
                        connection.execute(
                            """INSERT INTO audit_events
                               (tenant_id,id,actor_type,actor_id,action,resource_type,
                                resource_id,request_id,outcome,reason)
                               VALUES('tenant_default',?,'user','grant_user',
                                      'finding.transitioned','finding',?,?,'success',
                                      'transition_active_to_resolved: forged review')""",
                            ("aud_v10_" + suffix, finding_id, request_id),
                        )
                        connection.execute(
                            "UPDATE findings SET status='resolved',status_changed_at=? "
                            "WHERE tenant_id='tenant_default' AND finding_id=?",
                            (stamp, finding_id),
                        )
            after = connection.execute(
                "SELECT status,status_changed_at FROM findings "
                "WHERE tenant_id='tenant_default' AND finding_id=?", (finding_id,),
            ).fetchone()
            assert tuple(after) == tuple(before)
            assert connection.execute(
                "SELECT COUNT(*) FROM finding_transitions WHERE tenant_id='tenant_default' "
                "AND finding_id=?", (finding_id,),
            ).fetchone()[0] == transition_count
            assert connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' "
                "AND resource_type='finding' AND resource_id=? "
                "AND action IN ('finding.transitioned','finding.reopened')", (finding_id,),
            ).fetchone()[0] == finding_audit_count
        finally:
            connection.close()
    finally:
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))


def test_postgresql_administrator_bootstrap_transaction(postgres_backend, monkeypatch):
    schema_name = "batch11_bootstrap_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    application_backend = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = application_backend.connect()
    try:
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        connection.execute(
            "INSERT INTO tenant_context_keys(key_id,secret_hex,active) "
            "VALUES('test-assertion-key',?,TRUE)",
            ("11" * 32,),
        )
        monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_KEY_ID", "test-assertion-key")
        monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "11" * 32)
        connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_boot','Bootstrap tenant','active')")
        roles = connection.execute(
            "SELECT id,name FROM roles WHERE tenant_id='tenant_default' ORDER BY name"
        ).fetchall()
        for role in roles:
            new_role_id = "boot_" + role["name"]
            connection.execute(
                "INSERT INTO roles(id,tenant_id,name) VALUES(?, 'tenant_boot', ?)",
                (new_role_id, role["name"]),
            )
            connection.execute(
                "INSERT INTO role_permissions(role_id,permission_code) "
                "SELECT ?,permission_code FROM role_permissions WHERE role_id=?",
                (new_role_id, role["id"]),
            )
        connection.commit()
    finally:
        connection.close()

    from backend import bootstrap_user

    async def fake_jwks(_url):
        return {"keys": [{"kid": "test", "kty": "RSA", "use": "sig", "alg": "RS256"}]}

    monkeypatch.setattr(db_connection, "_backend", application_backend)
    monkeypatch.setattr(bootstrap_user, "_fetch_jwks", fake_jwks)
    try:
        user_id = bootstrap_user.bootstrap(
            "tenant_boot", "https://bootstrap.test", "operator-subject",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api",
        )
        verify = application_backend.connect()
        try:
            assert verify.execute("SELECT status FROM users WHERE id=?", (user_id,)).fetchone()[0] == "active"
            assert verify.execute(
                "SELECT bootstrap_subject,status FROM provider_connections WHERE tenant_id='tenant_boot'"
            ).fetchone()[:] == ("operator-subject", "active")
            assert verify.execute(
                "SELECT COUNT(*) FROM membership_role_grants WHERE tenant_id='tenant_boot' "
                "AND user_id=? AND source_kind='administrator'", (user_id,),
            ).fetchone()[0] == 1
            assert verify.execute(
                "SELECT COUNT(*) FROM identity_audit_events WHERE tenant_id='tenant_boot' "
                "AND action='bootstrap.recovery_completed'",
            ).fetchone()[0] == 1
        finally:
            verify.close()
        print("REAL_INFRA POSTGRESQL administrator_bootstrap=transactional pass")
    finally:
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))


def test_postgresql_application_auth_assets_events_detection_audit(
        postgres_backend, api_env, tmp_path, monkeypatch):
    assert db_connection.get_database_backend().name == "sqlite"
    client, token, _ = api_env
    schema_name = "batch11_app_" + uuid.uuid4().hex
    schema = sql.Identifier(schema_name)
    with postgres_backend.transaction() as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
    schema_dsn = make_conninfo(postgres_backend.config.dsn,
                               options=f"-c search_path={schema_name},public")
    application_backend = PostgresBackend(PostgresConfig(dsn=schema_dsn))
    connection = application_backend.connect()
    try:
        assert migrate(connection) == LATEST_SCHEMA_VERSION
        connection.execute(
            "INSERT INTO tenant_context_keys(key_id,secret_hex,active) "
            "VALUES('test-assertion-key',?,TRUE)",
            ("11" * 32,),
        )
        monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_KEY_ID", "test-assertion-key")
        monkeypatch.setenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "11" * 32)
        connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
        connection.execute("INSERT INTO roles(id,tenant_id,name) VALUES('role_b_admin','tenant_b','tenant_admin')")
        connection.execute(
            "INSERT INTO role_permissions(role_id,permission_code) "
            "SELECT 'role_b_admin',permission_code FROM role_permissions "
            "WHERE role_id='role_default_tenant_admin'")
        for user_id, subject in (("user_a", "subject-a"), ("user_b", "subject-b"),
                                 ("user_ro", "subject-ro"), ("user_c", "subject-c")):
            connection.execute(
                "INSERT INTO users(id,issuer,subject,email,display_name,status) "
                "VALUES(?, 'https://issuer.test', ?, ?, ?, 'active')",
                (user_id, subject, f"{user_id}@test", user_id),
            )
        for tenant_id, user_id in (("tenant_default", "user_a"), ("tenant_b", "user_b"),
                                       ("tenant_default", "user_ro"), ("tenant_default", "user_c")):
            connection.execute(
                "INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')",
                (tenant_id, user_id),
            )
        for provider_id, tenant_id, user_id in (("pc_a", "tenant_default", "user_a"),
                                                 ("pc_b", "tenant_b", "user_b")):
            connection.execute(
                """INSERT INTO provider_connections
                   (id,tenant_id,name,issuer,jwks_url,audience,status,approved_by,approved_at,created_by)
                   VALUES(?,?, 'Test provider','https://issuer.test','https://issuer.test/jwks',
                          'sentinel-api','active',?,CURRENT_TIMESTAMP,?)""",
                (provider_id, tenant_id, user_id, user_id),
            )
            subject = "subject-a" if user_id == "user_a" else "subject-b"
            connection.execute(
                """INSERT INTO external_identities
                   (id,tenant_id,provider_connection_id,subject,user_id,linked_by,link_method,status)
                   VALUES(?,?,?,?,?,?,'verified_flow','active')""",
                ("ei_" + user_id, tenant_id, provider_id, subject, user_id, user_id),
            )
        connection.execute(
            """INSERT INTO external_identities
               (id,tenant_id,provider_connection_id,subject,user_id,linked_by,link_method,status)
               VALUES('ei_user_ro','tenant_default','pc_a','subject-ro','user_ro','user_a',
                      'verified_flow','active')""")
        connection.execute(
            """INSERT INTO external_identities
               (id,tenant_id,provider_connection_id,subject,user_id,linked_by,link_method,status)
               VALUES('ei_user_c','tenant_default','pc_a','subject-c','user_c','user_a',
                      'verified_flow','active')""")
        for tenant_id, user_id, role_id, grant_id in (
            ("tenant_default", "user_a", "role_default_tenant_admin", "grant_a"),
            ("tenant_b", "user_b", "role_b_admin", "grant_b"),
            ("tenant_default", "user_ro", "role_default_read_only", "grant_ro"),
        ):
            connection.execute(
                """INSERT INTO membership_role_grants
                   (id,tenant_id,user_id,role_id,source_kind,source_key,granted_by)
                   VALUES(?,?,?,?,'administrator',?,?)""",
                (grant_id, tenant_id, user_id, role_id, grant_id, "user_a" if user_id == "user_ro" else user_id),
            )
        connection.execute(
            "INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) "
            "VALUES('tenant_b','asset_b','server','Tenant B server','active')")
        connection.commit()
    finally:
        connection.close()

    monkeypatch.setattr(db_connection, "_backend", application_backend)
    try:
        unauthorized = client.get("/api/v1/me", headers={"X-Tenant-ID": "tenant_default"})
        assert unauthorized.status_code == 401
        headers = auth(token("subject-a"))
        identity = client.get("/api/v1/me", headers=headers)
        assert identity.status_code == 200, identity.text
        assert identity.json()["tenant_id"] == "tenant_default"
        tenant_list = client.get("/api/v1/tenants", headers=headers)
        assert tenant_list.status_code == 200
        assert {item["id"] for item in tenant_list.json()["tenants"]} == {"tenant_default"}
        members = client.get("/api/v1/tenants/tenant_default/members", headers=headers)
        assert members.status_code == 200, members.text
        assert any(member["user_id"] == "user_a" for member in members.json()["members"])
        provisioned = client.post("/api/v1/tenants/tenant_default/members", headers=headers, json={
            "provider_connection_id": "pc_a", "subject": "subject-c",
            "email": "user_c@test", "display_name": "PostgreSQL member", "role": "read_only",
        })
        assert provisioned.status_code == 201, provisioned.text
        assert provisioned.json()["user_id"] == "user_c"
        assert client.get("/api/v1/tenants/tenant_b/assets", headers=headers).status_code == 404

        read_only = auth(token("subject-ro"))
        denied = client.post("/api/v1/tenants/tenant_default/assets", headers=read_only,
                             json={"asset_type": "server", "name": "Denied asset"})
        assert denied.status_code == 403
        created = client.post("/api/v1/tenants/tenant_default/assets", headers=headers, json={
            "asset_type": "server", "name": "PostgreSQL application asset",
            "tags": ["postgres", "integration"],
            "identifiers": [{"type": "hostname", "value": "postgres-app.test"}],
        })
        assert created.status_code == 201, created.text
        asset_id = created.json()["id"]
        read_asset = client.get(f"/api/v1/tenants/tenant_default/assets/{asset_id}", headers=headers)
        assert read_asset.status_code == 200
        assert read_asset.json()["name"] == "PostgreSQL application asset"
        assert client.get("/api/v1/tenants/tenant_default/assets/asset_b", headers=headers).status_code == 404
        relationship_connection = application_backend.connect()
        try:
            try:
                relationship_connection.execute(
                    """INSERT INTO asset_relationships
                       (tenant_id,id,source_asset_id,relationship_type,target_asset_id,source)
                       VALUES(?,? ,?,'depends_on',?,'postgres_test')""",
                    ("tenant_default", "cross_tenant_relation", asset_id, "asset_b"),
                )
            except sqlite3.IntegrityError:
                relationship_connection.rollback()
            else:
                raise AssertionError("PostgreSQL composite tenant FK allowed a cross-tenant relationship")
        finally:
            relationship_connection.close()

        response, raw_body, signing_key, credential = _new_event(
            client, tmp_path / "unused-sqlite-path", tmp_path,
            idempotency_key="postgres-application-event",
        )
        assert response.status_code == 202, response.text
        event_id = response.json()["event_id"]
        duplicate_baseline = application_backend.connect()
        try:
            alert_count_before_duplicate = duplicate_baseline.execute(
                "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=? AND event_id=?",
                ("tenant_default", event_id),
            ).fetchone()[0]
            outbox_count_before_duplicate = duplicate_baseline.execute(
                "SELECT COUNT(*) FROM event_outbox WHERE tenant_id=? AND event_id=?",
                ("tenant_default", event_id),
            ).fetchone()[0]
        finally:
            duplicate_baseline.close()
        assert alert_count_before_duplicate >= 1 and outbox_count_before_duplicate == 1
        event_path = "/api/v1/tenants/tenant_default/events"
        timestamp, nonce = str(int(time.time())), uuid.uuid4().hex
        signature = signing_key.sign(signing_message(
            method="POST", path=event_path, timestamp=timestamp, nonce=nonce, raw_body=raw_body,
        )).hex()
        duplicate = client.post(event_path, content=raw_body, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": credential["key_id"],
            "X-Sentinel-Timestamp": timestamp, "X-Sentinel-Nonce": nonce,
            "X-Sentinel-Signature": signature,
        })
        assert duplicate.status_code == 202 and duplicate.json()["duplicate"] is True

        from datetime import datetime

        from backend.events.handoff import SQLiteEventOutbox

        with application_backend.transaction() as outbox_connection:
            entry = SQLiteEventOutbox().claim_batch(
                outbox_connection, worker_id="postgres-batch11", now=datetime.now(UTC), limit=1,
            )[0]
            assert entry.event_id == event_id
            assert SQLiteEventOutbox().complete(
                outbox_connection, tenant_id="tenant_default", outbox_id=entry.outbox_id,
                lease_token=entry.lease_token, completed_at=datetime.now(UTC),
            )

        listed_alerts = client.get("/api/v1/tenants/tenant_default/alerts", headers=headers)
        assert listed_alerts.status_code == 200, listed_alerts.text
        alert = next(item for item in listed_alerts.json()["alerts"]
                     if item["evidence"]["event_id"] == event_id)
        acknowledged = client.post(
            f"/api/v1/tenants/tenant_default/alerts/{alert['alert_id']}/acknowledge",
            headers=headers, json={"reason": "PostgreSQL integration verification"},
        )
        assert acknowledged.status_code == 200 and acknowledged.json()["status"] == "acknowledged"
        resolved = client.post(
            f"/api/v1/tenants/tenant_default/alerts/{alert['alert_id']}/resolve",
            headers=headers, json={"reason": "PostgreSQL integration verification complete"},
        )
        assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"
        history = client.get(
            f"/api/v1/tenants/tenant_default/alerts/{alert['alert_id']}/history", headers=headers,
        )
        assert history.status_code == 200 and len(history.json()["transitions"]) == 3

        verify = application_backend.connect()
        try:
            assert verify.execute(
                "SELECT COUNT(*) FROM security_events WHERE tenant_id=? AND event_id=? "
                "AND record_kind='normalized'", ("tenant_default", event_id),
            ).fetchone()[0] == 1
            assert verify.execute(
                "SELECT status FROM event_outbox WHERE tenant_id=? AND event_id=?",
                ("tenant_default", event_id),
            ).fetchone()[0] == "completed"
            assert verify.execute(
                "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id=? AND event_id=?",
                ("tenant_default", event_id),
            ).fetchone()[0] == alert_count_before_duplicate
            assert verify.execute(
                "SELECT COUNT(*) FROM event_outbox WHERE tenant_id=? AND event_id=?",
                ("tenant_default", event_id),
            ).fetchone()[0] == outbox_count_before_duplicate
            assert verify.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id=? AND action='event.ingested'",
                ("tenant_default",),
            ).fetchone()[0] == 1
            assert verify.execute(
                "SELECT COUNT(*) FROM detection_alert_transitions WHERE tenant_id=? AND alert_id=?",
                ("tenant_default", alert["alert_id"]),
            ).fetchone()[0] == 3
            try:
                verify.execute(
                    "UPDATE audit_events SET reason='tampered' WHERE tenant_id=? AND action='event.ingested'",
                    ("tenant_default",),
                )
            except sqlite3.IntegrityError:
                verify.rollback()
            else:
                raise AssertionError("PostgreSQL append-only audit trigger allowed an update")
        finally:
            verify.close()

        try:
            with application_backend.transaction() as tx:
                tx.execute(
                    "INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) "
                    "VALUES('tenant_default','rollback_asset','server','Rollback','active')")
                raise RuntimeError("controlled application rollback")
        except RuntimeError as exc:
            assert str(exc) == "controlled application rollback"
        verify = application_backend.connect()
        try:
            assert verify.execute("SELECT 1 FROM assets WHERE id='rollback_asset'").fetchone() is None
        finally:
            verify.close()

        from backend.events import service as event_service

        class FailingOutbox:
            def enqueue(self, *_args, **_kwargs):
                raise sqlite3.IntegrityError("controlled outbox insertion failure")

        original_outbox = event_service.EVENT_OUTBOX
        monkeypatch.setattr(event_service, "EVENT_OUTBOX", FailingOutbox())
        rollback_body = json.dumps(
            build_synthetic_event(idempotency_key="postgres-rollback-event"),
            separators=(",", ":"),
        ).encode()
        rollback_timestamp, rollback_nonce = str(int(time.time())), uuid.uuid4().hex
        rollback_signature = signing_key.sign(signing_message(
            method="POST", path=event_path, timestamp=rollback_timestamp,
            nonce=rollback_nonce, raw_body=rollback_body,
        )).hex()
        failed = client.post(event_path, content=rollback_body, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": credential["key_id"],
            "X-Sentinel-Timestamp": rollback_timestamp, "X-Sentinel-Nonce": rollback_nonce,
            "X-Sentinel-Signature": rollback_signature,
        })
        assert failed.status_code == 503
        monkeypatch.setattr(event_service, "EVENT_OUTBOX", original_outbox)
        verify = application_backend.connect()
        try:
            assert verify.execute(
                "SELECT COUNT(*) FROM security_events WHERE idempotency_key=?",
                ("postgres-rollback-event",),
            ).fetchone()[0] == 0
            assert verify.execute(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id=? AND action='event.ingested'",
                ("tenant_default",),
            ).fetchone()[0] == 1
        finally:
            verify.close()
        supporting_body = json.dumps(
            build_synthetic_event(idempotency_key="postgres-supporting-finding"),
            separators=(",", ":"),
        ).encode()
        from test_event_ingestion import _signed_headers

        supporting = client.post(
            event_path, content=supporting_body,
            headers=_signed_headers(credential["key_id"], signing_key, "tenant_default", supporting_body),
        )
        assert supporting.status_code == 202, supporting.text
        supporting_id = supporting.json()["detection"]["finding_ids"][0]
        app_dsn = require_disposable(os.environ.get("SENTINEL_REAL_POSTGRES_APP_DSN"))
        options = f"-c search_path={schema_name},public"
        restricted_dsn = (make_conninfo(app_dsn, options=options) if app_dsn else
                          make_conninfo(schema_dsn, options=options + " -c role=sentinel_app"))
        restricted_backend = PostgresBackend(PostgresConfig(dsn=restricted_dsn))
        with restricted_backend.transaction() as restricted:
            assert restricted.execute("SELECT current_user").fetchone()[0] == "sentinel_app"
            assert restricted.execute("SELECT count(*) FROM investigation_cases").fetchone()[0] == 0
            assert not restricted.execute(
                "SELECT has_table_privilege(current_user,'investigation_cases','DELETE')"
            ).fetchone()[0]
        with pytest.raises((sqlite3.DatabaseError, psycopg.Error)):
            with restricted_backend.transaction() as restricted:
                restricted.execute(
                    "INSERT INTO investigation_cases(tenant_id,case_id,title,created_by,created_at) "
                    "VALUES('tenant_default','cas_unscoped','Denied','user_a','2026-12-10')"
                )
        alert_url = f"/api/v1/tenants/tenant_default/alerts/{alert['alert_id']}"
        link_url = f"{alert_url}/findings/{supporting_id}"
        with monkeypatch.context() as context:
            context.setattr(db_connection, "_backend", restricted_backend)
            body = {"reason": "Evidence supports the same investigation"}
            first_link = client.request("PUT", link_url, headers=headers, json=body)
            assert first_link.status_code == 200, first_link.text
            assert first_link.json() == {"finding_id": supporting_id, "relation_role": "supporting"}
            retry = client.request("PUT", link_url, headers=headers, json=body)
            assert retry.status_code == 200 and retry.json() == first_link.json()
            assert first_link.json() in client.get(alert_url, headers=headers).json()["finding_refs"]
            trace_headers = {**headers, "X-Request-ID": "pg-analyst-evidence-trace"}
            finding = client.get(f"/api/v1/tenants/tenant_default/findings/{supporting_id}",
                                 headers=trace_headers)
            assert finding.status_code == 200
            refs = {item["kind"]: item["id"] for item in finding.json()["evidence_refs"]}
            assert refs == {
                "event": supporting.json()["event_id"], "evidence": supporting.json()["raw_payload_ref"],
            }
            normalized = client.get(f"/api/v1/tenants/tenant_default/events/{refs['event']}",
                                    headers=trace_headers)
            assert normalized.status_code == 200 and normalized.json()["raw_payload_ref"] == refs["evidence"]
            other_headers = auth(token("subject-b"), tenant="tenant_b")
            other_url = link_url.replace("/tenant_default/", "/tenant_b/")
            assert client.request("PUT", other_url, headers=other_headers, json=body).status_code == 404
            assert client.get(f"/api/v1/tenants/tenant_b/events/{refs['event']}",
                              headers=other_headers).status_code == 404
            reopened = client.post(f"{alert_url}/reopen", headers=headers, json=body)
            assert reopened.status_code == 200, reopened.text
            assert reopened.json()["status"] == "new"
            assert reopened.json()["resolved_at"] is None
            assert reopened.json()["acknowledged_at"] is None
            assert first_link.json() in reopened.json()["finding_refs"]
            reopened_history = client.get(f"{alert_url}/history", headers=headers).json()["transitions"]
            assert reopened_history[:3] == history.json()["transitions"]
            assert (reopened_history[-1]["from_status"], reopened_history[-1]["to_status"]) == ("resolved", "new")
            cases_url = "/api/v1/tenants/tenant_default/cases"
            case = client.post(cases_url, headers=headers, json={"title": "Isolated investigation"})
            assert case.status_code == 201, case.text
            assert case.json()["status"] == "draft"
            case_id = case.json()["case_id"]
            assert client.get(f"{cases_url}/{case_id}", headers=headers).json() == case.json()
            assert client.get(f"/api/v1/tenants/tenant_b/cases/{case_id}",
                              headers=other_headers).status_code == 404
            case_alerts = f"{cases_url}/{case_id}/alerts"
            case_link = client.request("PUT", f"{case_alerts}/{alert['alert_id']}",
                                       headers=headers, json=body)
            assert case_link.status_code == 200, case_link.text
            assert client.get(case_alerts, headers=headers).json() == [case_link.json()]
            assert client.get(case_alerts.replace("/tenant_default/", "/tenant_b/"),
                              headers=other_headers).status_code == 404
            transitions = f"{cases_url}/{case_id}/transitions"
            for revision, status in enumerate(("open", "closed", "open"), start=1):
                payload = {"status": status, "revision": revision, "reason": "Analyst review"}
                result = client.post(transitions, headers=headers, json=payload)
                assert result.status_code == 200, result.text
                assert (result.json()["status"], result.json()["revision"]) == (status, revision + 1)
                assert client.post(transitions, headers=headers, json=payload).status_code == 409
            assert client.post(transitions.replace("/tenant_default/", "/tenant_b/"),
                               headers=other_headers, json=payload).status_code == 404
            assert client.get(case_alerts, headers=headers).json() == [case_link.json()]
            with application_backend.transaction() as configure_reviewer:
                configure_reviewer.execute(
                    """INSERT INTO role_permissions(role_id,permission_code)
                       VALUES('role_default_read_only','cases:read'),
                             ('role_default_read_only','response:approve')"""
                )
            granted = client.post("/api/v1/tenants/tenant_default/members", headers=headers, json={
                "provider_connection_id": "pc_a", "subject": "subject-ro", "role": "incident_reviewer",
            })
            assert granted.status_code == 201, granted.text
            from test_m2_capabilities import verify_incident, verify_usage

            verify_incident(client, f"{cases_url}/{case_id}", headers, read_only, alert["evidence"]["raw_payload_ref"])
            verify_usage(client, "/api/v1/tenants/tenant_default", headers, monkeypatch, minimum_events=2)
            recommendations = f"{cases_url}/{case_id}/recommendations"
            response = client.post(recommendations, headers=headers,
                                   json={"recommendation": "Review the synthetic session policy"})
            assert response.status_code == 201, response.text
            decision_url = f"{recommendations}/{response.json()['recommendation_id']}"
            decision = {"reason": "Reviewed the synthetic alert"}
            assert client.post(f"{decision_url}/approval", headers=headers, json=decision).status_code == 403
            approved = client.post(f"{decision_url}/approval", headers=read_only, json=decision)
            assert approved.status_code == 201, approved.text
            assert approved.json()["approved_by"] == "user_ro"
            assert client.get(decision_url, headers=headers).json()["approval"] == approved.json()
            assert client.get(decision_url.replace("/tenant_default/", "/tenant_b/"),
                              headers=other_headers).status_code == 404
        with restricted_backend.transaction() as unscoped:
            for table in ("investigation_case_state", "response_recommendations", "response_approvals"):
                assert unscoped.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
                assert not unscoped.execute(
                    "SELECT has_table_privilege(current_user, ?, 'DELETE')", (table,),
                ).fetchone()[0]
            assert not unscoped.execute(
                "SELECT has_table_privilege(current_user,'response_approvals','UPDATE')"
            ).fetchone()[0]
        with application_backend.transaction() as verify_link:
            assert verify_link.execute(
                "SELECT count(*) FROM audit_events WHERE tenant_id='tenant_default' "
                "AND actor_type='user' AND action='finding.alert.linked' AND resource_id=?",
                (alert["alert_id"],),
            ).fetchone()[0] == 1
            assert verify_link.execute(
                "SELECT count(*) FROM audit_events WHERE tenant_id='tenant_default' "
                "AND actor_id='user_a' AND action='case.transitioned' AND resource_id=?",
                (case_id,),
            ).fetchone()[0] == 3
            reads = verify_link.execute(
                "SELECT action FROM audit_events WHERE tenant_id='tenant_default' "
                "AND request_id='pg-analyst-evidence-trace' AND outcome='success'",
            ).fetchall()
            assert {row[0] for row in reads} == {"finding.read", "event.read"}
        print("REAL_INFRA POSTGRESQL application=auth,tenant_context,rbac,assets,signed_event,canonical,outbox,"
              "detection,alert,audit tenant_isolation=pass duplicate=idempotent rollback=pass audit_append_only=pass")
    finally:
        with postgres_backend.transaction() as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))
