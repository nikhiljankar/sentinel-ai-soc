"""Phase 3.6 Batch 3: first-admin provisioning hardening and authenticated
alert-lifecycle coverage (temporary databases only; no live data touched).

Covers:
- bootstrap duplicate protection and secret-free CLI output
- bootstrap fail-safe when the tenant administrator role is missing
- an end-to-end path: bootstrap -> OIDC authentication -> detection -> lifecycle
- security_analyst authorization for the alert API
- role denials, cross-tenant denial, and evidence/history integrity
"""
import asyncio
import json
import re
import sqlite3
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from test_event_ingestion import _body, _credential, _signed_headers

from backend import bootstrap_user
from backend.bootstrap_user import bootstrap
from backend.database import connection as db_connection
from backend.database.migrations import migrate
from backend.identity import auth
from backend.main import app

BOOT_ISSUER = "https://bootstrap.test"


class _Client:
    """Same synchronous ASGI wrapper pattern as tests.conftest."""

    def __init__(self, application):
        import httpx
        self._transport = httpx.ASGITransport(app=application)

    def request(self, method, url, **kwargs):
        async def _call():
            import httpx
            async with httpx.AsyncClient(transport=self._transport, base_url="http://test") as client:
                return await client.request(method, url, **kwargs)
        return asyncio.run(_call())

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)


@pytest.fixture
def identity_db(tmp_path, monkeypatch):
    """A migrated temporary database with one active tenant and no identities."""
    path = tmp_path / "identity-alerts.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", path)
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys=ON")
    migrate(connection)
    connection.commit()
    connection.close()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})

    async def fake_fetch_jwks(url):
        return {"keys": [public_jwk]}

    monkeypatch.setattr(auth, "_fetch_jwks", fake_fetch_jwks)
    monkeypatch.setattr(bootstrap_user, "_fetch_jwks", fake_fetch_jwks)
    monkeypatch.setattr(auth, "_jwks_cache", {})
    monkeypatch.setattr(auth, "_jwks_refresh_after", {})

    def token(subject, **overrides):
        claims = {"iss": BOOT_ISSUER, "aud": "sentinel-api", "sub": subject,
                  "iat": int(time.time()), "exp": int(time.time()) + 300}
        claims.update(overrides)
        return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})

    token.signing_key = private_key
    return path, token


def _db(path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _bootstrap_admin(db_path, subject="operator-subject", **overrides):
    return bootstrap("tenant_default", BOOT_ISSUER, subject,
                     jwks_url=BOOT_ISSUER + "/jwks", audience="sentinel-api", **overrides)


def test_bootstrap_duplicate_protection_and_secret_free_output(identity_db, capsys, monkeypatch):
    db_path, _ = identity_db
    monkeypatch.setattr("sys.argv", [
        "bootstrap_user.py", "bootstrap", "--tenant", "tenant_default",
        "--issuer", BOOT_ISSUER, "--subject", "operator-subject",
        "--jwks-url", BOOT_ISSUER + "/jwks", "--audience", "sentinel-api",
    ])
    bootstrap_user.main()
    output = capsys.readouterr().out
    assert re.fullmatch(
        r"Bootstrap completed for tenant tenant_default: user_id=usr_[0-9a-f]{32}\n", output)
    # No provider configuration, URL or credential material may be echoed.
    for forbidden in ("jwks", "audience", "sentinel-api", "https://", "subject"):
        assert forbidden not in output

    # Re-running the bootstrap must fail safely without a second administrator.
    with pytest.raises(SystemExit):
        bootstrap_user.main()
    assert "eligible tenant administrator already exists" in capsys.readouterr().err
    connection = _db(db_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM membership_role_grants WHERE source_kind='administrator'"
        ).fetchone()[0] == 1
        actions = {row[0] for row in connection.execute(
            "SELECT action FROM identity_audit_events")}
        assert "bootstrap.recovery_completed" in actions
    finally:
        connection.close()


def test_bootstrap_fails_safely_when_admin_role_is_missing(identity_db, monkeypatch):
    db_path, _ = identity_db
    connection = _db(db_path)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("DELETE FROM role_permissions WHERE role_id='role_default_tenant_admin'")
    connection.execute("DELETE FROM roles WHERE id='role_default_tenant_admin'")
    connection.commit()
    connection.close()

    with pytest.raises(ValueError, match="administrator role is missing"):
        _bootstrap_admin(db_path)
    connection = _db(db_path)
    try:
        # Nothing was provisioned and the provider stays pending.
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM external_identities").fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM membership_role_grants").fetchone()[0] == 0
        # The rolled-back transaction leaves no provider row at all (the
        # pending provider is created and activated only on full success).
        assert connection.execute(
            "SELECT COUNT(*) FROM provider_connections").fetchone()[0] == 0
        denial = connection.execute(
            """SELECT action,outcome FROM identity_audit_events ORDER BY rowid DESC LIMIT 1"""
        ).fetchone()
        assert tuple(denial) == ("bootstrap.recovery_denied", "failure")
    finally:
        connection.close()


def test_bootstrapped_admin_authenticates_and_manages_alerts_end_to_end(identity_db, tmp_path):
    db_path, token = identity_db
    user_id = _bootstrap_admin(db_path)

    client = _Client(app)
    admin_headers = {"Authorization": f"Bearer {token('operator-subject')}",
                     "X-Tenant-ID": "tenant_default"}

    # The bootstrapped identity authenticates and can read the alert surface.
    assert client.get("/api/v1/tenants/tenant_default/alerts", headers=admin_headers).json()["count"] == 0

    # A signed workload event is evaluated; the alert belongs to the tenant.
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202, accepted.text
    assert accepted.json()["detection"]["alerts_created"] == 1

    alert = client.get("/api/v1/tenants/tenant_default/alerts", headers=admin_headers).json()["alerts"][0]
    alert_id = alert["alert_id"]
    base = f"/api/v1/tenants/tenant_default/alerts/{alert_id}"
    evidence_before = json.dumps(alert["evidence"], sort_keys=True)

    resolved_too_early = client.post(base + "/resolve", headers=admin_headers, json={"reason": "skip"})
    assert resolved_too_early.status_code == 409
    acknowledged = client.post(base + "/acknowledge", headers=admin_headers, json={"reason": "triage"})
    assert acknowledged.status_code == 200
    resolved = client.post(base + "/resolve", headers=admin_headers, json={"reason": "closed"})
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"

    history = client.get(base + "/history", headers=admin_headers).json()["transitions"]
    assert [(t["from_status"], t["to_status"]) for t in history] == [
        (None, "new"), ("new", "acknowledged"), ("acknowledged", "resolved")]

    # Evidence references are immutable across the lifecycle.
    final = client.get(base, headers=admin_headers).json()
    assert json.dumps(final["evidence"], sort_keys=True) == evidence_before
    assert final["evidence"]["event_id"] == accepted.json()["event_id"]

    connection = _db(db_path)
    try:
        assert connection.execute(
            "SELECT user_id FROM external_identities WHERE link_method='admin_recovery'"
        ).fetchone()[0] == user_id
        denied = connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='alert.transition.denied'"
        ).fetchone()[0]
        assert denied == 1
    finally:
        connection.close()


def test_security_analyst_lifecycle_and_role_denials(api_env, tmp_path):
    client, token, database_path = api_env
    # Provision a tenant_default security analyst (temporary database only).
    connection = sqlite3.connect(database_path)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute(
        "INSERT INTO users(id,issuer,subject,email,display_name,status) "
        "VALUES('user_analyst','https://issuer.test','subject-analyst','an@test','Analyst','active')")
    connection.execute(
        "INSERT INTO tenant_memberships(tenant_id,user_id,status) "
        "VALUES('tenant_default','user_analyst','active')")
    connection.execute(
        "INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) "
        "VALUES('ei_analyst','tenant_default','pc_default','subject-analyst','user_analyst','verified_flow')")
    connection.execute(
        "INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) "
        "VALUES('grant_analyst','tenant_default','user_analyst','role_default_security_analyst','administrator','test:analyst','user_a')")
    connection.commit()
    connection.close()

    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202 and accepted.json()["detection"]["alerts_created"] == 1

    analyst_headers = {"Authorization": f"Bearer {token('subject-analyst')}", "X-Tenant-ID": "tenant_default"}
    tenant_b_headers = {"Authorization": f"Bearer {token('subject-b')}", "X-Tenant-ID": "tenant_b"}
    read_only_headers = {"Authorization": f"Bearer {token('subject-ro')}", "X-Tenant-ID": "tenant_default"}

    alerts = client.get("/api/v1/tenants/tenant_default/alerts", headers=analyst_headers)
    assert alerts.status_code == 200 and alerts.json()["count"] == 1
    alert_id = alerts.json()["alerts"][0]["alert_id"]
    base = f"/api/v1/tenants/tenant_default/alerts/{alert_id}"

    # Cross-tenant access is denied even for a privileged analyst.
    assert client.get("/api/v1/tenants/tenant_b/alerts", headers=analyst_headers).status_code == 404
    assert client.get(base, headers=tenant_b_headers).status_code == 404

    # Read-only membership has no alert permissions at all.
    assert client.get("/api/v1/tenants/tenant_default/alerts", headers=read_only_headers).status_code == 403

    assert client.post(base + "/acknowledge", headers=analyst_headers, json={"reason": "analyst triage"}).status_code == 200
    # Invalid transition: acknowledge twice.
    assert client.post(base + "/acknowledge", headers=analyst_headers, json={"reason": "again"}).status_code == 409
    assert client.post(base + "/resolve", headers=analyst_headers, json={"reason": "analyst closed"}).status_code == 200

    history = client.get(base + "/history", headers=analyst_headers).json()["transitions"]
    assert [(t["from_status"], t["to_status"]) for t in history] == [
        (None, "new"), ("new", "acknowledged"), ("acknowledged", "resolved")]

    connection = sqlite3.connect(database_path)
    try:
        # Every permitted and denied transition has durable audit evidence,
        # and the alert still references the original accepted event.
        audit_actions = {row[0] for row in connection.execute(
            "SELECT action FROM audit_events WHERE resource_type='detection_alert'")}
        assert {"alert.acknowledged", "alert.resolved",
                "alert.transition.denied"} <= audit_actions
        evidence = json.loads(connection.execute(
            "SELECT evidence_json FROM detection_alerts WHERE alert_id=?", (alert_id,)).fetchone()[0])
        assert evidence["event_id"] == accepted.json()["event_id"]
        assert evidence["ingestion_id"] == accepted.json()["ingestion_id"]
        # Append-only enforcement on the transition history.
        try:
            connection.execute(
                "UPDATE detection_alert_transitions SET reason='tampered' WHERE alert_id=?", (alert_id,))
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("transition history must be append-only")
    finally:
        connection.close()
