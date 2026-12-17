from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from backend import provider_setup
from backend.database.connection import get_connection


def test_provider_setup_is_authorized_validated_and_audited(api_env, monkeypatch):
    monkeypatch.setattr(provider_setup, "_fetch_jwks", AsyncMock(return_value={"keys": [{"kid": "k", "kty": "RSA", "use": "sig", "alg": "RS256"}]}))
    created = provider_setup.register_provider("user_a", "tenant_default", "Secondary IdP",
                                              "https://secondary.example", "https://secondary.example/keys",
                                              "sentinel-api-secondary")
    assert created["status"] == "pending_approval"
    active = provider_setup.approve_provider("user_a", "tenant_default", created["id"])
    assert active["status"] == "active"
    linked = provider_setup.link_identity("user_a", "tenant_default", created["id"], "verified-secondary-sub",
                                         email="new@example.test")
    assert linked["status"] == "active"
    connection = get_connection()
    try:
        assert tuple(connection.execute("SELECT status,audience FROM provider_connections WHERE id=?", (created["id"],)).fetchone()) == ("active", "sentinel-api-secondary")
        identity = connection.execute("SELECT link_method,status FROM external_identities WHERE id=?", (linked["external_identity_id"],)).fetchone()
        assert tuple(identity) == ("admin_recovery", "active")
        actions = {row[0] for row in connection.execute("SELECT action FROM identity_audit_events WHERE provider_connection_id=?", (created["id"],))}
        assert {"provider.registered", "provider.activated", "identity.linked"} <= actions
    finally:
        connection.close()


def test_provider_setup_rejects_unauthorized_actor_and_unsafe_configuration(api_env, monkeypatch):
    monkeypatch.setattr(provider_setup, "_fetch_jwks", AsyncMock(return_value={"keys": [{"kid": "k", "kty": "RSA", "use": "sig", "alg": "RS256"}]}))
    with pytest.raises(HTTPException) as denied:
        provider_setup.register_provider("user_ro", "tenant_default", "Bad", "https://other.example",
                                         "https://other.example/jwks", "api")
    assert denied.value.status_code == 403
    with pytest.raises(ValueError, match="HTTPS endpoint"):
        provider_setup.register_provider("user_a", "tenant_default", "Bad", "https://other.example",
                                         "http://127.0.0.1/jwks", "api")
    connection = get_connection()
    try:
        assert connection.execute("SELECT COUNT(*) FROM provider_connections WHERE issuer='https://other.example'").fetchone()[0] == 0
    finally:
        connection.close()


def test_provider_setup_rechecks_actor_and_identity_conflicts(api_env, monkeypatch):
    monkeypatch.setattr(provider_setup, "_fetch_jwks", AsyncMock(return_value={"keys": [{"kid": "k", "kty": "RSA", "use": "sig", "alg": "RS256"}]}))
    provider = provider_setup.register_provider("user_a", "tenant_default", "Secondary IdP",
                                                "https://secondary.example", "https://secondary.example/keys", "api")
    provider_setup.approve_provider("user_a", "tenant_default", provider["id"])
    linked = provider_setup.link_identity("user_a", "tenant_default", provider["id"], "subject-new")
    with pytest.raises(HTTPException) as conflict:
        provider_setup.link_identity("user_a", "tenant_default", provider["id"], "subject-new")
    assert conflict.value.status_code == 409

    connection = get_connection()
    try:
        connection.execute("UPDATE membership_role_grants SET revoked_at=CURRENT_TIMESTAMP,revoked_by='user_a' WHERE id='grant_a'")
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(HTTPException) as unauthorized_after_revoke:
        provider_setup.link_identity("user_a", "tenant_default", provider["id"], "another-subject")
    assert unauthorized_after_revoke.value.status_code == 403
    assert linked["status"] == "active"


def test_provider_setup_can_explicitly_expand_bootstrap_scope(api_env, monkeypatch):
    monkeypatch.setattr(provider_setup, "_fetch_jwks", AsyncMock(return_value={"keys": [{"kid": "k", "kty": "RSA", "use": "sig", "alg": "RS256"}]}))
    connection = get_connection()
    try:
        connection.execute("UPDATE provider_connections SET status='suspended' WHERE id='pc_default'")
        connection.execute("UPDATE provider_connections SET bootstrap_subject='subject-a' WHERE id='pc_default'")
        connection.execute("UPDATE provider_connections SET status='active' WHERE id='pc_default'")
        connection.commit()
    finally:
        connection.close()
    result = provider_setup.expand_bootstrap_provider("user_a", "tenant_default", "pc_default")
    assert result["scope"] == "tenant"
    connection = get_connection()
    try:
        assert connection.execute("SELECT bootstrap_subject FROM provider_connections WHERE id='pc_default'").fetchone()[0] is None
        assert connection.execute("SELECT action FROM identity_audit_events WHERE action='provider.scope_expanded'").fetchone()[0] == "provider.scope_expanded"
    finally:
        connection.close()
