"""W2.2 on real PostgreSQL with production roles: migrate as sentinel_owner, run as
the restricted sentinel_app. Proves forced RLS per tenant, that the column grants
allow exactly what the service needs (import, re-scan closing, KEV upsert), and
that the app role cannot delete findings, rewrite a CVE id, or edit scan history.
"""
import sqlite3
import uuid
from types import SimpleNamespace

import pytest

pytest.importorskip("psycopg")
from psycopg import sql
from psycopg.conninfo import make_conninfo
from test_postgres_infrastructure import postgres_backend  # noqa: F401 - pytest fixture

from backend.database import connection as db_connection
from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate
from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.database.tenant_context import (
    create_tenant_context_assertion,
)
from backend.events.errors import EventServiceError
from backend.vulnerabilities import service

pytestmark = [pytest.mark.real_infrastructure, pytest.mark.postgresql]
SIGNER = "vuln-test-signer"


@pytest.fixture
def restricted(api_env, postgres_backend, request, monkeypatch):  # noqa: F811
    schema_name = "w22_vuln_" + uuid.uuid4().hex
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
                           permissions={"vulnerabilities:read", "vulnerabilities:manage"})


def _report(*cves):
    return {"Results": [{"Vulnerabilities": [
        {"VulnerabilityID": cve, "PkgName": "openssl", "Severity": "HIGH",
         "CVSS": {"nvd": {"V3Score": 8.1}}} for cve in cves]}]}


def test_vulnerability_rls_and_grants_on_postgres(restricted, monkeypatch):
    app, bind = restricted
    a, b = _principal("op_a", "tenant_default"), _principal("op_b", "tenant_b")

    def tx(user="op_a", tenant="tenant_default"):
        bind(user, tenant)  # tenant assertions are single-use
        return app.transaction()

    for user, tenant, asset in (("op_a", "tenant_default", "ast_a"), ("op_b", "tenant_b", "ast_b")):
        with tx(user, tenant) as conn:
            conn.execute("INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state,criticality) "
                         "VALUES(?,?,'server',?,'active','high')", (tenant, asset, asset + "-host"))

    def call(fn, principal, **kwargs):
        bind(principal.user_id, principal.tenant_id)
        return fn(principal=principal, **kwargs)

    first = call(service.import_scan, a, asset_id="ast_a", scanner="trivy",
                 report=_report("CVE-2024-1111", "CVE-2024-2222"), request_id="r1", source_ip=None)
    assert (first["total"], first["new"]) == (2, 2)
    again = call(service.import_scan, a, asset_id="ast_a", scanner="trivy",
                 report=_report("CVE-2024-1111"), request_id="r2", source_ip=None)
    assert again["fixed"] == 1  # needs UPDATE(status, fixed_at): the grant is sufficient
    call(service.import_scan, b, asset_id="ast_b", scanner="trivy",
         report=_report("CVE-2024-3333"), request_id="r3", source_ip=None)
    with pytest.raises(EventServiceError) as missing:  # RLS hides tenant_b's asset
        call(service.import_scan, a, asset_id="ast_b", scanner="trivy",
             report=_report("CVE-2024-4444"), request_id="r4", source_ip=None)
    assert missing.value.status_code == 404

    monkeypatch.setattr(service.kev, "fetch", lambda client=None: ([{
        "cve_id": "CVE-2024-1111", "date_added": "2024-05-01", "vendor_project": "", "product": "",
        "name": "", "ransomware_use": "known"}], 0))
    for _ in range(2):  # second run exercises ON CONFLICT DO UPDATE under the column grant
        assert call(service.sync_kev, a, request_id="r5", source_ip=None)["status"] == "succeeded"

    listed = call(service.list_findings, a, severity=None, kev_only=False, status=None, asset_id=None,
                  query=None, limit=50, offset=0)
    assert sorted((i["cve_id"], i["status"], i["kev"]) for i in listed["items"]) == [
        ("CVE-2024-1111", "open", True), ("CVE-2024-2222", "fixed", False)]
    ranked = call(service.asset_risk, a, limit=10)["assets"]
    assert [(r["asset_id"], r["risk"]) for r in ranked] == [("ast_a", 24.4)]

    # Privileges are checked before execution, so "WHERE false" isolates the permission
    # check from constraints and triggers (which would also make these statements fail).
    for statement in ("DELETE FROM vulnerability_findings WHERE false",
                      "UPDATE vulnerability_findings SET cve_id=cve_id WHERE false",
                      "UPDATE vulnerability_findings SET asset_id=asset_id WHERE false",
                      "UPDATE vulnerability_findings SET tenant_id=tenant_id WHERE false",
                      "UPDATE vulnerability_scan_runs SET status=status WHERE false",
                      "UPDATE kev_catalog SET cve_id=cve_id WHERE false",
                      "DELETE FROM kev_catalog WHERE false"):
        with pytest.raises(sqlite3.DatabaseError, match="permission denied"), tx() as conn:
            conn.execute(statement)
    with tx() as conn:
        allowed = conn.execute(
            "SELECT has_column_privilege('vulnerability_findings','status','UPDATE'),"
            " has_column_privilege('vulnerability_findings','cve_id','UPDATE'),"
            " has_table_privilege('vulnerability_scan_runs','UPDATE'),"
            " has_table_privilege('vulnerability_findings','DELETE')").fetchone()
    assert tuple(allowed) == (True, False, False, False)
    with pytest.raises(sqlite3.DatabaseError), tx() as conn:
        conn.execute("INSERT INTO kev_catalog(tenant_id,cve_id,date_added,ransomware_use,synced_at) "
                     "VALUES('tenant_b','CVE-2024-9999','2024-01-01','unknown','x')")
    with tx() as conn:
        assert conn.execute("SELECT count(*) FROM vulnerability_findings").fetchone()[0] == 2
