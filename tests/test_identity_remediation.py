import asyncio
import sqlite3
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from backend import bootstrap_user
from backend.database.connection import get_connection
from backend.identity import auth
from backend.tenants.service import add_member


def headers_for(token, tenant="tenant_default"):
    return {"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant}


def _signed_token(key, *, subject, audience="sentinel-api", issuer="https://issuer.test", kid="rotated"):
    claims = {"iss": issuer, "aud": audience, "sub": subject,
              "iat": int(time.time()), "exp": int(time.time()) + 300}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


def _jwk(key, kid):
    value = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    value.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return value


def test_provider_specific_audience_and_jwks_key_isolation(api_env, monkeypatch):
    client, original_token, _ = api_env
    key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_b = _jwk(key_b, "tenant-b-key")
    connection = get_connection()
    try:
        connection.execute("UPDATE provider_connections SET status='suspended' WHERE id='pc_b'")
        connection.execute("UPDATE provider_connections SET jwks_url='https://tenant-b.example.test/keys',audience='tenant-b-api',config_version=config_version+1 WHERE id='pc_b'")
        connection.execute("UPDATE provider_connections SET status='active' WHERE id='pc_b'")
        connection.commit()
    finally:
        connection.close()

    requested = []

    async def fetch(url):
        requested.append(url)
        return {"keys": [jwk_b]}

    monkeypatch.setattr(auth, "_fetch_jwks", fetch)
    auth._jwks_cache.clear()
    auth._jwks_refresh_after.clear()
    valid = _signed_token(key_b, subject="subject-b", audience=["other", "tenant-b-api"], kid="tenant-b-key")
    accepted = client.get("/api/v1/me", headers=headers_for(valid, "tenant_b"))
    assert accepted.status_code == 200, accepted.text
    assert requested == ["https://tenant-b.example.test/keys"]
    assert client.get("/api/v1/me", headers=headers_for(
        _signed_token(key_b, subject="subject-b", audience="sentinel-api", kid="tenant-b-key"), "tenant_b"
    )).status_code == 401
    assert client.get("/api/v1/me", headers=headers_for(original_token("subject-b"), "tenant_b")).status_code == 401


def test_unknown_kid_refreshes_provider_cache_for_rotation(api_env, monkeypatch):
    client, _, _ = api_env
    key_old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    docs = [{"keys": [_jwk(key_old, "old-key")]}, {"keys": [_jwk(key_new, "new-key")]}]
    calls = []

    async def rotating_fetch(url):
        calls.append(url)
        return docs.pop(0)

    monkeypatch.setattr(auth, "_fetch_jwks", rotating_fetch)
    auth._jwks_cache.clear()
    auth._jwks_refresh_after.clear()
    token = _signed_token(key_new, subject="subject-a", kid="new-key")
    response = client.get("/api/v1/me", headers=headers_for(token))
    assert response.status_code == 200, response.text
    assert calls == ["https://issuer.test/jwks", "https://issuer.test/jwks"]


def test_untrusted_issuer_cannot_select_jwks_and_identity_does_not_cross_tenants(api_env, monkeypatch):
    client, original_token, _ = api_env
    requested = []
    provider_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(
        original_token.signing_key.public_key(), as_dict=True
    )
    provider_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})

    async def fetch(url):
        requested.append(url)
        return {"keys": [provider_jwk]}

    monkeypatch.setattr(auth, "_fetch_jwks", fetch)
    auth._jwks_cache.clear()
    auth._jwks_refresh_after.clear()
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    malicious = _signed_token(attacker_key, subject="subject-a", issuer="https://127.0.0.1/jwks")
    assert client.get("/api/v1/me", headers=headers_for(malicious)).status_code == 401
    assert requested == []

    # A subject provisioned only in tenant A is not an identity in tenant B,
    # even when both tenants trust the same issuer and have active providers.
    tenant_b_token = original_token("subject-a")
    assert client.get("/api/v1/me", headers=headers_for(tenant_b_token, "tenant_b")).status_code == 403
    assert requested == ["https://issuer.test/jwks"]


def test_expired_token_and_safe_jwks_endpoint_validation(api_env):
    client, token, _ = api_env
    expired = jwt.encode({"iss": "https://issuer.test", "aud": "sentinel-api", "sub": "subject-a",
                          "iat": int(time.time()) - 600, "exp": int(time.time()) - 60},
                         token.signing_key, algorithm="RS256",
                         headers={"kid": "test-key"})
    assert client.get("/api/v1/me", headers=headers_for(expired)).status_code == 401
    for url in ("http://public.example/jwks", "https://user:pass@public.example/jwks",
                "https://public.example:444/jwks", "https://127.0.0.1/jwks"):
        try:
            auth.validate_provider_configuration("https://issuer.example", url, "api")
            if "127.0.0.1" in url:
                asyncio.run(auth._public_addresses("127.0.0.1"))
        except ValueError:
            continue
        raise AssertionError(f"unsafe provider URL accepted: {url}")


def test_active_provider_missing_auth_config_fails_closed(api_env, monkeypatch):
    client, token, _ = api_env
    calls = []

    async def fetch(url):
        calls.append(url)
        return {"keys": []}

    monkeypatch.setattr(auth, "_fetch_jwks", fetch)
    connection = get_connection()
    try:
        connection.execute("DROP TRIGGER provider_connections_active_config_immutable")
        connection.execute("DROP TRIGGER provider_connections_require_auth_config_activate")
        connection.execute("UPDATE provider_connections SET status='suspended' WHERE id='pc_default'")
        connection.execute("UPDATE provider_connections SET audience=NULL,jwks_url=NULL WHERE id='pc_default'")
        connection.execute("UPDATE provider_connections SET status='active' WHERE id='pc_default'")
        connection.commit()
    finally:
        connection.close()
    response = client.get("/api/v1/me", headers=headers_for(token("subject-a")))
    assert response.status_code == 401
    assert calls == []


def test_migrated_admin_recovery_unblocks_only_selected_subject(api_env, monkeypatch):
    client, token, _ = api_env
    monkeypatch.setattr(bootstrap_user, "_fetch_jwks", auth._fetch_jwks)
    connection = get_connection()
    try:
        connection.execute("UPDATE provider_connections SET status='pending_approval',approved_by=NULL,approved_at=NULL WHERE id='pc_default'")
        connection.commit()
    finally:
        connection.close()
    result = bootstrap_user.bootstrap("tenant_default", "https://issuer.test", "subject-a")
    assert result == "user_a"
    assert client.get("/api/v1/me", headers=headers_for(token("subject-a"))).status_code == 200
    assert client.get("/api/v1/me", headers=headers_for(token("subject-ro"))).status_code == 401


def test_member_service_rechecks_authorization(api_env):
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        add_member("user_ro", "tenant_default", provider_connection_id="pc_default",
                   subject="subject-a", email=None, display_name=None, role_name="read_only")
    assert error.value.status_code == 403


def test_application_startup_does_not_run_migrations(monkeypatch):
    from backend.database import migrations
    from backend.main import app

    def fail_if_migrated(*args, **kwargs):
        raise AssertionError("application startup must not run migrations")

    monkeypatch.setattr(migrations, "migrate", fail_if_migrated)

    async def startup():
        async with app.router.lifespan_context(app):
            pass

    asyncio.run(startup())


def test_authentication_event_has_context_and_no_token_material(api_env):
    client, token, _ = api_env
    bearer = token("subject-a")
    request_id = "request-auth-context"
    assert client.get("/api/v1/me", headers={**headers_for(bearer), "X-Request-ID": request_id}).status_code == 200
    connection = get_connection()
    try:
        event = connection.execute(
            "SELECT action,outcome,request_id,source_ip,details_json FROM identity_audit_events WHERE request_id=?",
            (request_id,),
        ).fetchone()
        assert event[0:3] == ("authentication.accepted", "success", request_id)
        assert bearer not in " ".join(str(v) for v in event)
    finally:
        connection.close()


@pytest.mark.parametrize("headers,category", [
    ({"X-Tenant-ID": "tenant_default", "X-Request-ID": "no-auth"}, "missing_bearer"),
    ({"Authorization": "Basic abc", "X-Tenant-ID": "tenant_default", "X-Request-ID": "bad-scheme"},
     "unsupported_authentication_scheme"),
    ({"Authorization": "Bearer not-a-jwt-secret", "X-Tenant-ID": "tenant_default", "X-Request-ID": "bad-jwt"},
     "malformed_jwt"),
])
def test_early_bearer_failures_are_audited_without_credentials(api_env, headers, category):
    client, _, _ = api_env
    response = client.get("/api/v1/me", headers=headers)
    assert response.status_code == 401
    connection = get_connection()
    try:
        event = connection.execute(
            "SELECT action,outcome,request_id,details_json FROM identity_audit_events WHERE request_id=?",
            (headers["X-Request-ID"],),
        ).fetchone()
        assert event[0:3] == ("authentication.denied", "denied", headers["X-Request-ID"])
        assert f'"category":"{category}"' in event[3]
        assert "not-a-jwt-secret" not in event[3]
    finally:
        connection.close()


@pytest.mark.parametrize("failure,category", [
    ("expired", "expired_jwt"),
    ("audience", "invalid_audience"),
    ("signature", "invalid_signature"),
    ("unknown_kid", "unknown_key_id"),
])
def test_jwt_validation_failures_have_safe_audit_categories(api_env, monkeypatch, failure, category):
    client, token_factory, _ = api_env
    signing_key = token_factory.signing_key
    public_jwk = _jwk(signing_key, "test-key")

    async def fetch(_url):
        return {"keys": [public_jwk]}

    monkeypatch.setattr(auth, "_fetch_jwks", fetch)
    auth._jwks_cache.clear()
    auth._jwks_refresh_after.clear()
    now = int(time.time())
    claims = {"iss": "https://issuer.test", "aud": "sentinel-api", "sub": "subject-a",
              "iat": now, "exp": now + 300}
    key = signing_key
    kid = "test-key"
    if failure == "expired":
        claims["exp"] = now - 60
    elif failure == "audience":
        claims["aud"] = "wrong-api"
    elif failure == "signature":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif failure == "unknown_kid":
        kid = "not-in-provider-jwks"
    bearer = jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})
    request_id = "jwt-failure-" + failure
    response = client.get("/api/v1/me", headers={**headers_for(bearer), "X-Request-ID": request_id})
    assert response.status_code == 401
    connection = get_connection()
    try:
        event = connection.execute(
            "SELECT details_json FROM identity_audit_events WHERE request_id=?", (request_id,)
        ).fetchone()
        assert f'"category":"{category}"' in event[0]
        assert bearer not in event[0]
    finally:
        connection.close()


@pytest.mark.parametrize("failure,category", [
    ("issuer", "invalid_issuer"),
    ("provider", "inactive_provider"),
])
def test_unavailable_issuer_and_provider_failures_are_audited(api_env, failure, category):
    client, token, _ = api_env
    bearer = token("subject-a", **({"iss": "https://unconfigured-issuer.test"} if failure == "issuer" else {}))
    if failure == "provider":
        connection = get_connection()
        try:
            connection.execute("UPDATE provider_connections SET status='suspended' WHERE id='pc_default'")
            connection.commit()
        finally:
            connection.close()
    request_id = "provider-failure-" + failure
    response = client.get("/api/v1/me", headers={**headers_for(bearer), "X-Request-ID": request_id})
    assert response.status_code == 401
    connection = get_connection()
    try:
        event = connection.execute("SELECT details_json FROM identity_audit_events WHERE request_id=?", (request_id,)).fetchone()
        assert f'"category":"{category}"' in event[0]
    finally:
        connection.close()


def test_tenant_onboarding_uses_verified_principal_and_revoke_preserves_grant_history(api_env):
    client, token, _ = api_env
    admin_headers = headers_for(token("subject-a"))
    created = client.post("/api/v1/tenants", headers=admin_headers, json={"name": "Onboarded tenant"})
    assert created.status_code == 201, created.text
    new_tenant = created.json()["id"]
    whoami = client.get("/api/v1/me", headers=headers_for(token("subject-a"), new_tenant))
    assert whoami.status_code == 200, whoami.text
    forged = client.post("/api/v1/tenants", headers=admin_headers,
                         json={"name": "Forged", "issuer": "https://attacker.invalid", "subject": "victim"})
    assert forged.status_code == 422

    connection = get_connection()
    try:
        connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_ro_admin','tenant_default','user_ro','role_default_tenant_admin','administrator','test:second-admin','user_a')")
        connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_ro_extra','tenant_default','user_ro','role_default_read_only','administrator','test:extra','user_a')")
        connection.commit()
    finally:
        connection.close()
    revoked = client.post("/api/v1/tenants/tenant_default/role-grants/grant_ro_extra/revoke",
                          headers={**admin_headers, "X-Request-ID": "grant-revoke-test"},
                          json={"reason": "remove duplicate reader grant"})
    assert revoked.status_code == 200, revoked.text
    assert client.get("/api/v1/me", headers=headers_for(token("subject-ro"))).status_code == 200
    connection = get_connection()
    try:
        row = connection.execute("SELECT revoked_at,revoked_by,revoke_reason FROM membership_role_grants WHERE id='grant_ro_extra'").fetchone()
        assert row[0] is not None and row[1:] == ("user_a", "remove duplicate reader grant")
        audit = connection.execute("SELECT actor_user_id,action,outcome,request_id,source_ip,details_json FROM identity_audit_events WHERE action='role_grant.revoked' ORDER BY rowid DESC LIMIT 1").fetchone()
        assert audit[0:3] == ("user_a", "role_grant.revoked", "success")
        assert audit[3] == "grant-revoke-test" and audit[4]
        assert "grant_ro_extra" in audit[5] and "administrator" in audit[5]
    finally:
        connection.close()


def test_tenant_onboarding_failure_leaves_no_partial_rows(api_env):
    client, token, _ = api_env
    connection = get_connection()
    try:
        connection.execute("CREATE TRIGGER injected_onboarding_failure BEFORE INSERT ON external_identities WHEN NEW.tenant_id NOT IN ('tenant_default','tenant_b') BEGIN SELECT RAISE(ABORT,'injected identity failure'); END")
        connection.commit()
        before_tenants = connection.execute("SELECT COUNT(*) FROM tenants").fetchone()[0]
    finally:
        connection.close()
    try:
        client.post("/api/v1/tenants", headers=headers_for(token("subject-a")), json={"name": "Rollback tenant"})
    except sqlite3.IntegrityError as exc:
        assert "injected identity failure" in str(exc)
    else:
        raise AssertionError("injected onboarding failure must abort the request")
    connection = get_connection()
    try:
        assert connection.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] == before_tenants
        assert connection.execute("SELECT COUNT(*) FROM provider_connections WHERE tenant_id NOT IN ('tenant_default','tenant_b')").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM tenant_memberships WHERE tenant_id NOT IN ('tenant_default','tenant_b')").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM identity_audit_events WHERE tenant_id NOT IN ('tenant_default','tenant_b')").fetchone()[0] == 0
    finally:
        connection.close()


def test_revocation_endpoint_denies_cross_tenant_and_non_admin(api_env):
    client, token, _ = api_env
    denied = client.post("/api/v1/tenants/tenant_default/role-grants/grant_a/revoke",
                         headers=headers_for(token("subject-ro")), json={"reason": "denied"})
    assert denied.status_code == 403
    cross = client.post("/api/v1/tenants/tenant_b/role-grants/grant_b/revoke",
                        headers=headers_for(token("subject-a")), json={"reason": "cross tenant"})
    assert cross.status_code == 404
    final_admin = client.post("/api/v1/tenants/tenant_default/role-grants/grant_a/revoke",
                              headers=headers_for(token("subject-a")), json={"reason": "last admin"})
    assert final_admin.status_code == 409


def test_legacy_roles_and_cross_tenant_role_cannot_authorize(api_env):
    client, token, _ = api_env
    connection = get_connection()
    try:
        connection.execute("DELETE FROM membership_role_grants WHERE user_id='user_ro'")
        connection.commit()
        try:
            connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key) VALUES('bad-cross-role','tenant_default','user_a','role_b_admin','administrator','bad')")
        except sqlite3.IntegrityError:
            connection.rollback()
        else:
            raise AssertionError("cross-tenant role grant must be rejected")
        connection.commit()
    finally:
        connection.close()
    result = client.get("/api/v1/me", headers=headers_for(token("subject-ro")))
    assert result.status_code == 200 and result.json()["permissions"] == []
