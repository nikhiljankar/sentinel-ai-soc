import sqlite3

from backend.database.connection import get_connection


def auth(token, tenant="tenant_default"):
    return {"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant}


def test_readiness_recovers_after_connection_failure(api_env, monkeypatch):
    from backend import main

    client, _, _ = api_env

    def unavailable():
        raise sqlite3.OperationalError("connection unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(main, "get_connection", unavailable)
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 503
    assert client.get("/health/ready").json() == {"status": "ready", "database": "ok"}


def test_opt_in_search_readiness_checks_restricted_index_and_fails_closed(api_env, monkeypatch):
    from backend.analyst_search import access

    client, _, _ = api_env
    monkeypatch.setenv('SENTINEL_ANALYST_SEARCH_READINESS_TENANT', 'tenant_default')
    calls = []

    class Reader:
        def search(self, *, index, body, params):
            calls.append((index, body, params))
            return {'timed_out': False, '_shards': {'failed': 0}}

        def close(self):
            calls.append('closed')

    monkeypatch.setattr(access, 'open_reader', lambda tenant: (Reader(), 'events-index'))
    response = client.get('/health/ready')
    assert response.status_code == 200 and response.json()['search'] == 'ok'
    assert calls[0][0] == 'events-index'
    assert calls[0][1]['size'] == 0 and calls[0][1]['query'] == {'match_none': {}}
    assert calls[0][2]['allow_partial_search_results'] == 'false'
    assert calls[1] == 'closed'

    def unavailable(tenant):
        raise RuntimeError('sensitive backend detail')

    monkeypatch.setattr(access, 'open_reader', unavailable)
    response = client.get('/health/ready')
    assert response.status_code == 503 and response.json() == {'detail': 'Search unavailable'}
    assert client.get('/health/live').status_code == 200
    monkeypatch.setenv('SENTINEL_ANALYST_SEARCH_READINESS_TENANT', '')
    assert client.get('/health/ready').status_code == 503


def test_search_readiness_rejects_partial_backend_results(monkeypatch):
    from backend.analyst_search import access, readiness
    import pytest

    class Reader:
        def search(self, **kwargs):
            return {'timed_out': False, '_shards': {'failed': 1}}

        def close(self):
            pass

    monkeypatch.setenv('SENTINEL_ANALYST_SEARCH_READINESS_TENANT', 'tenant_default')
    monkeypatch.setattr(access, 'open_reader', lambda tenant: (Reader(), 'events-index'))
    with pytest.raises(RuntimeError):
        readiness.check()


def test_existing_routes_require_auth_and_preserve_payload_contract(api_env):
    client, token, _ = api_env
    assert client.get("/").status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").json() == {"status": "ready", "database": "ok"}
    assert client.get("/assets").status_code == 401

    headers = auth(token("subject-a"))
    listing = client.get("/assets", headers=headers)
    assert listing.status_code == 200
    assert listing.json()["count"] == 0
    created = client.post("/assets", headers=headers, json={
        "asset_name": "legacy-api-host", "ip_address": "192.0.2.9",
        "asset_type": "server", "operating_system": "Ubuntu 24.04",
    })
    assert created.status_code == 201
    assert isinstance(created.json()["asset_id"], int)
    assert created.json()["asset"]["asset_name"] == "legacy-api-host"


def test_tenant_isolation_assets_relationships_and_audit(api_env):
    client, token, _ = api_env
    headers = auth(token("subject-a"))
    assert client.get("/api/v1/tenants/tenant_b/assets", headers=headers).status_code == 404
    assert client.get("/api/v1/tenants/tenant_b/audit-events", headers=headers).status_code == 404
    assert client.get("/api/v1/tenants/tenant_default/audit-events/audit_b", headers=headers).status_code == 404

    created = client.post("/api/v1/tenants/tenant_default/assets", headers=headers, json={
        "asset_type": "server", "name": "tenant-a-host",
        "operating_system": "Ubuntu", "software_version": "24.04",
        "hostname": "A-HOST.example.test", "identifiers": [{"type": "ip", "value": "2001:db8::1"}],
        "tags": ["production"],
    })
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["hostname"] == "a-host.example.test"
    assert body["tags"] == ["production"]
    assert {i["value"] for i in body["identifiers"]} >= {"2001:db8::1", "a-host.example.test"}

    cross_link = client.post(
        f"/api/v1/tenants/tenant_default/assets/{body['id']}/relationships",
        headers=headers,
        json={"relationship_type": "depends_on", "target_asset_id": "asset_b"},
    )
    assert cross_link.status_code == 404

    connection = get_connection()
    try:
        assert connection.execute("SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default'").fetchone()[0] >= 1
        assert connection.execute("SELECT COUNT(*) FROM asset_relationships WHERE tenant_id='tenant_default'").fetchone()[0] == 0
    finally:
        connection.close()


def test_tenant_constraints_block_cross_tenant_relationship_insert(api_env):
    _, _, _ = api_env
    connection = get_connection()
    try:
        connection.execute("INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) VALUES('tenant_default','asset_a','server','a','active')")
        connection.commit()
        try:
            connection.execute("INSERT INTO asset_relationships(tenant_id,id,source_asset_id,relationship_type,target_asset_id,source) VALUES('tenant_default','rel_bad','asset_a','depends_on','asset_b','test')")
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("composite tenant foreign key should reject cross-tenant target")
    finally:
        connection.close()


def test_asset_update_uses_version_and_audit_is_append_only(api_env):
    client, token, _ = api_env
    headers = auth(token("subject-a"))
    created = client.post("/api/v1/tenants/tenant_default/assets", headers=headers, json={
        "asset_type": "endpoint", "name": "workstation-1", "tags": [],
    })
    assert created.status_code == 201, created.text
    asset = created.json()
    malformed = client.patch(f"/api/v1/tenants/tenant_default/assets/{asset['id']}",
                             headers={**headers, "If-Match": "prefix1suffix"},
                             json={"criticality": "high"})
    assert malformed.status_code == 400
    weak = client.patch(f"/api/v1/tenants/tenant_default/assets/{asset['id']}",
                        headers={**headers, "If-Match": 'W/"1"'}, json={"criticality": "high"})
    assert weak.status_code == 400
    updated = client.patch(
        f"/api/v1/tenants/tenant_default/assets/{asset['id']}", headers={**headers, "If-Match": '"1"'},
        json={"criticality": "high"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    stale = client.patch(
        f"/api/v1/tenants/tenant_default/assets/{asset['id']}", headers={**headers, "If-Match": '"1"'},
        json={"criticality": "low"},
    )
    assert stale.status_code == 409

    connection = get_connection()
    try:
        try:
            connection.execute("UPDATE audit_events SET reason='tampered' WHERE tenant_id='tenant_default'")
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("audit UPDATE must be rejected")
    finally:
        connection.close()


def test_invalid_oidc_issuer_audience_and_signature_are_rejected(api_env):
    client, token, _ = api_env
    good = token("subject-a")
    invalid = good[:-1] + ("a" if good[-1] != "a" else "b")
    response = client.get("/api/v1/me", headers={"Authorization": f"Bearer {invalid}"})
    assert response.status_code == 401
    wrong_issuer = client.get("/api/v1/me", headers=auth(token("subject-a", iss="https://attacker.test")))
    assert wrong_issuer.status_code == 401
    wrong_audience = client.get("/api/v1/me", headers=auth(token("subject-a", aud="other-api")))
    assert wrong_audience.status_code == 401


def test_permission_denials_are_audited(api_env):
    client, token, _ = api_env
    response = client.post("/api/v1/tenants/tenant_default/assets",
                           headers=auth(token("subject-ro")),
                           json={"asset_type": "server", "name": "forbidden-host"})
    assert response.status_code == 403
    connection = get_connection()
    try:
        event = connection.execute(
            "SELECT action,outcome,reason FROM audit_events WHERE tenant_id='tenant_default' ORDER BY occurred_at DESC,rowid DESC LIMIT 1"
        ).fetchone()
        assert event["action"] == "authorization.denied"
        assert event["outcome"] == "denied"
        assert "assets:create" in event["reason"]
    finally:
        connection.close()


def test_asset_validation_and_terminal_lifecycle(api_env):
    client, token, _ = api_env
    headers = auth(token("subject-a"))
    invalid = client.post("/api/v1/tenants/tenant_default/assets", headers=headers, json={
        "asset_type": "server", "name": "bad-address",
        "identifiers": [{"type": "ip", "value": "999.1.1.1"}],
    })
    assert invalid.status_code == 422

    created = client.post("/api/v1/tenants/tenant_default/assets", headers=headers, json={
        "asset_type": "ot_ics", "name": "plc-1",
        "operating_system": "Vendor RTOS", "software_version": "1.2",
    })
    assert created.status_code == 201
    asset = created.json()
    retired = client.patch(
        f"/api/v1/tenants/tenant_default/assets/{asset['id']}",
        headers={**headers, "If-Match": '"1"'}, json={"lifecycle_state": "decommissioned"},
    )
    assert retired.status_code == 200
    resurrected = client.patch(
        f"/api/v1/tenants/tenant_default/assets/{asset['id']}",
        headers={**headers, "If-Match": '"2"'}, json={"lifecycle_state": "active"},
    )
    assert resurrected.status_code == 409


def test_tenant_provider_identity_and_membership_lifecycle(api_env):
    client, token, _ = api_env
    headers = auth(token("subject-a"))
    connection = get_connection()
    try:
        for state in ("pending_approval", "suspended", "retired"):
            if state == "pending_approval":
                connection.execute("UPDATE provider_connections SET status=?,approved_by=NULL,approved_at=NULL WHERE id='pc_default'", (state,))
            else:
                connection.execute("UPDATE provider_connections SET status=?,approved_by='user_a',approved_at=CURRENT_TIMESTAMP WHERE id='pc_default'", (state,))
            connection.commit()
            assert client.get("/api/v1/me", headers=headers).status_code == 401
        connection.execute("UPDATE provider_connections SET status='active' WHERE id='pc_default'")
        connection.commit()
        assert client.get("/api/v1/me", headers=headers).status_code == 200

        connection.execute("UPDATE external_identities SET status='unlinked' WHERE id='ei_a'")
        connection.commit()
        assert client.get("/api/v1/me", headers=headers).status_code == 403
        connection.execute("UPDATE external_identities SET status='blocked' WHERE id='ei_a'")
        connection.commit()
        assert client.get("/api/v1/me", headers=headers).status_code == 403
        connection.execute("UPDATE external_identities SET status='active' WHERE id='ei_a'")
        connection.execute("UPDATE users SET status='disabled' WHERE id='user_a'")
        connection.commit()
        assert client.get("/api/v1/me", headers=headers).status_code == 403
        connection.execute("UPDATE users SET status='active' WHERE id='user_a'")
        connection.execute("UPDATE tenant_memberships SET status='revoked' WHERE tenant_id='tenant_default' AND user_id='user_a'")
        connection.commit()
        assert client.get("/api/v1/me", headers=headers).status_code == 403
    finally:
        connection.close()


def test_grants_are_authoritative_and_revocation_is_respected(api_env):
    client, token, _ = api_env
    headers = auth(token("subject-a"))
    connection = get_connection()
    try:
        connection.execute("DELETE FROM membership_role_grants WHERE id='grant_a'")
        connection.commit()
        body = client.get("/api/v1/me", headers=headers).json()
        assert body["permissions"] == []
        connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_a2','tenant_default','user_a','role_default_tenant_admin','migration','test:migration','user_a')")
        connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_a3','tenant_default','user_a','role_default_tenant_admin','administrator','test:independent','user_a')")
        connection.commit()
        body = client.get("/api/v1/me", headers=headers).json()
        assert "assets:create" in body["permissions"]
        connection.execute("UPDATE membership_role_grants SET revoked_at=CURRENT_TIMESTAMP,revoked_by='user_a' WHERE id='grant_a2'")
        connection.commit()
        assert "assets:create" in client.get("/api/v1/me", headers=headers).json()["permissions"]
        connection.execute("UPDATE membership_role_grants SET revoked_at=CURRENT_TIMESTAMP,revoked_by='user_a' WHERE id='grant_a3'")
        connection.commit()
        assert client.get("/api/v1/me", headers=headers).json()["permissions"] == []
    finally:
        connection.close()


def test_member_api_cannot_create_unverified_identity(api_env):
    client, token, _ = api_env
    response = client.post("/api/v1/tenants/tenant_default/members",
                           headers=auth(token("subject-a")),
                           json={"provider_connection_id": "pc_default", "issuer": "https://issuer.test",
                                 "subject": "never-linked", "role": "read_only"})
    assert response.status_code == 422
    compatible_payload = client.post("/api/v1/tenants/tenant_default/members",
                                     headers=auth(token("subject-a")),
                                     json={"issuer": "https://issuer.test", "subject": "never-linked",
                                           "role": "read_only"})
    assert compatible_payload.status_code == 422
