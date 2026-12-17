import base64
import json
import sqlite3
import time
from unittest.mock import AsyncMock

import pytest

from backend import bootstrap_user
from backend.bootstrap_user import bootstrap
from backend.database import connection as db_connection
from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate
from backend.identity import auth


def _recovery_approval(tmp_path, monkeypatch, *, tenant="tenant_default", provider="pc_boot",
                       issuer="https://bootstrap.test", subject="operator-subject",
                       jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", nonce=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private_key = Ed25519PrivateKey.generate()
    public_path = tmp_path / "recovery-public.pem"
    public_path.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setenv("SENTINEL_RECOVERY_PUBLIC_KEY_FILE", str(public_path))
    payload = {"operation": "emergency_admin_recovery", "tenant_id": tenant,
               "provider_id": provider, "issuer": issuer, "subject": subject,
               "jwks_url": jwks_url, "audience": audience,
               "expires_at": int(time.time()) + 300, "nonce": nonce or "n" * 32,
               "reference": "INC-RECOVERY-42"}
    signed = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    approval_path = tmp_path / "recovery-approval.json"
    approval_path.write_text(json.dumps({"payload": payload,
        "signature": base64.b64encode(private_key.sign(signed)).decode()}))
    return str(approval_path)


@pytest.fixture
def bootstrap_db(tmp_path, monkeypatch):
    path = tmp_path / "bootstrap.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", path)
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys=ON")
    migrate(connection)
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('pc_boot','tenant_default','Bootstrap provider','https://bootstrap.test','pending_approval')")
    connection.commit()
    connection.close()
    monkeypatch.setattr(bootstrap_user, "_fetch_jwks", AsyncMock(return_value={"keys": [{
        "kid": "key", "kty": "RSA", "use": "sig", "alg": "RS256"}]}))
    return path


def test_bootstrap_is_explicit_transactional_and_does_not_migrate(bootstrap_db, monkeypatch):
    from backend.database import init_db, migrations

    def fail_if_migrated(*args, **kwargs):
        raise AssertionError("bootstrap must not execute migrations")

    monkeypatch.setattr(migrations, "migrate", fail_if_migrated)
    monkeypatch.setattr(init_db, "migrate", fail_if_migrated)
    user_id = bootstrap("tenant_default", "https://bootstrap.test", "operator-subject",
                        jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")
    connection = sqlite3.connect(bootstrap_db)
    try:
        assert connection.execute("SELECT status FROM provider_connections WHERE id='pc_boot'").fetchone()[0] == "active"
        assert connection.execute("SELECT status FROM users WHERE id=?", (user_id,)).fetchone()[0] == "active"
        assert connection.execute("SELECT status FROM tenant_memberships WHERE tenant_id='tenant_default' AND user_id=?", (user_id,)).fetchone()[0] == "active"
        grant = connection.execute("SELECT source_kind,source_key FROM membership_role_grants WHERE user_id=?", (user_id,)).fetchone()
        assert grant[0] == "administrator"
        assert grant[1].startswith("bootstrap:tenant_default:")
        actions = {row[0] for row in connection.execute("SELECT action FROM identity_audit_events")}
        assert "bootstrap.recovery_completed" in actions
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == LATEST_SCHEMA_VERSION
        assert connection.execute("SELECT bootstrap_subject FROM provider_connections WHERE id='pc_boot'").fetchone()[0] == "operator-subject"
    finally:
        connection.close()
    with pytest.raises(ValueError, match="eligible tenant administrator already exists"):
        bootstrap("tenant_default", "https://bootstrap.test", "operator-subject",
                  jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")


def test_first_bootstrap_can_register_only_its_explicit_provider(bootstrap_db, monkeypatch):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("DELETE FROM provider_connections WHERE id='pc_boot'")
    connection.commit()
    connection.close()
    user_id = bootstrap("tenant_default", "https://new-idp.test", "first-subject",
                        jwks_url="https://new-idp.test/jwks", audience="sentinel-api")
    connection = sqlite3.connect(bootstrap_db)
    try:
        provider = connection.execute("SELECT issuer,status,bootstrap_subject,audience,jwks_url FROM provider_connections").fetchone()
        assert provider == ("https://new-idp.test", "active", "first-subject", "sentinel-api", "https://new-idp.test/jwks")
        assert connection.execute("SELECT COUNT(*) FROM external_identities WHERE user_id=?", (user_id,)).fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM membership_role_grants WHERE user_id=? AND source_kind='administrator'", (user_id,)).fetchone()[0] == 1
    finally:
        connection.close()


def test_bootstrap_rejects_invalid_inputs_without_partial_writes(bootstrap_db, monkeypatch):
    with pytest.raises(ValueError, match="HTTPS endpoint"):
        bootstrap("tenant_default", "https://bootstrap.test", "subject",
                  jwks_url="http://bootstrap.test/jwks", audience="sentinel-api")
    connection = sqlite3.connect(bootstrap_db)
    try:
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        assert connection.execute("SELECT status FROM provider_connections WHERE id='pc_boot'").fetchone()[0] == "pending_approval"
        assert connection.execute("SELECT action FROM identity_audit_events").fetchone()[0] == "bootstrap.recovery_denied"
    finally:
        connection.close()


def test_pending_migration_admin_recovery_is_subject_scoped(bootstrap_db, monkeypatch):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('legacy_admin','https://bootstrap.test','legacy-sub','active')")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('legacy_other','https://bootstrap.test','other-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','legacy_admin','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','legacy_other','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_legacy','tenant_default','pc_boot','legacy-sub','legacy_admin','migration')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_other','tenant_default','pc_boot','other-sub','legacy_other','migration')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key) VALUES('grant_legacy','tenant_default','legacy_admin','role_default_tenant_admin','migration','legacy:admin')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key) VALUES('grant_other','tenant_default','legacy_other','role_default_tenant_admin','migration','legacy:other')")
    connection.commit()
    connection.close()

    result = bootstrap("tenant_default", "https://bootstrap.test", "legacy-sub",
                       jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")
    assert result == "legacy_admin"
    connection = sqlite3.connect(bootstrap_db)
    try:
        assert connection.execute("SELECT status,bootstrap_subject FROM provider_connections WHERE id='pc_boot'").fetchone() == ("active", "legacy-sub")
        grants = connection.execute("SELECT source_kind,source_key FROM membership_role_grants WHERE user_id='legacy_admin' AND revoked_at IS NULL ORDER BY source_kind").fetchall()
        assert [row[0] for row in grants] == ["administrator", "migration"]
        assert grants[0][1].startswith("bootstrap:tenant_default:")
        assert connection.execute("SELECT status FROM users WHERE id='legacy_other'").fetchone()[0] == "active"
        assert connection.execute("SELECT COUNT(*) FROM identity_audit_events WHERE action='bootstrap.recovery_completed'").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM membership_role_grants WHERE source_kind='idp_group'").fetchone()[0] == 0
    finally:
        connection.close()


def test_bootstrap_rejects_disabled_target_and_rolls_back_mid_transaction(bootstrap_db, monkeypatch):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('disabled_user','https://bootstrap.test','disabled-sub','disabled')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','disabled_user','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_disabled','tenant_default','pc_boot','disabled-sub','disabled_user','migration')")
    connection.commit()
    connection.close()
    with pytest.raises(ValueError, match="disabled"):
        bootstrap("tenant_default", "https://bootstrap.test", "disabled-sub",
                  jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")

    connection = sqlite3.connect(bootstrap_db)
    connection.execute("CREATE TRIGGER reject_admin_grant BEFORE INSERT ON membership_role_grants BEGIN SELECT RAISE(ABORT,'injected grant failure'); END")
    connection.commit()
    connection.close()
    with pytest.raises(sqlite3.IntegrityError, match="injected grant failure"):
        bootstrap("tenant_default", "https://bootstrap.test", "new-sub",
                  jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")
    connection = sqlite3.connect(bootstrap_db)
    try:
        assert connection.execute("SELECT COUNT(*) FROM users WHERE subject='new-sub'").fetchone()[0] == 0
        assert connection.execute("SELECT status FROM provider_connections WHERE id='pc_boot'").fetchone()[0] == "pending_approval"
        assert connection.execute("SELECT COUNT(*) FROM external_identities WHERE subject='new-sub'").fetchone()[0] == 0
        assert connection.execute("SELECT action FROM identity_audit_events ORDER BY rowid DESC LIMIT 1").fetchone()[0] == "bootstrap.recovery_denied"
    finally:
        connection.close()


def test_bootstrap_rejects_invalid_tenant_subject_and_revoked_membership(bootstrap_db, monkeypatch):
    with pytest.raises(ValueError, match="tenant"):
        bootstrap("missing-tenant", "https://bootstrap.test", "valid-sub",
                  jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")
    with pytest.raises(ValueError, match="subject"):
        bootstrap("tenant_default", "https://bootstrap.test", " ",
                  jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('revoked_user','https://bootstrap.test','revoked-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','revoked_user','revoked')")
    # External identity FK requires membership presence, not active membership.
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_revoked','tenant_default','pc_boot','revoked-sub','revoked_user','migration')")
    connection.commit()
    connection.close()
    with pytest.raises(ValueError, match="inactive"):
        bootstrap("tenant_default", "https://bootstrap.test", "revoked-sub",
                  jwks_url="https://bootstrap.test/jwks", audience="sentinel-api")


def test_emergency_recovery_is_offline_target_bound_audited_and_replay_controlled(
        bootstrap_db, monkeypatch, tmp_path):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('target','https://bootstrap.test','target-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','target','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_target','tenant_default','pc_boot','target-sub','target','migration')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key) VALUES('old_admin','tenant_default','target','role_default_tenant_admin','migration','legacy:target')")
    connection.commit()
    connection.close()
    approval = _recovery_approval(tmp_path, monkeypatch, subject="target-sub")

    async def unavailable(_url):
        raise AssertionError("emergency recovery must not contact JWKS")
    monkeypatch.setattr(auth, "_fetch_jwks", unavailable)
    recovered = bootstrap_user.emergency_recover(
        "tenant_default", "pc_boot", "https://bootstrap.test", "target-sub",
        jwks_url="https://bootstrap.test/jwks", audience="sentinel-api",
        authorization_file=approval, request_id="recovery-request")
    assert recovered == "target"
    connection = sqlite3.connect(bootstrap_db)
    try:
        assert connection.execute("SELECT status,bootstrap_subject FROM provider_connections WHERE id='pc_boot'").fetchone() == ("active", "target-sub")
        assert connection.execute("SELECT COUNT(*) FROM membership_role_grants WHERE tenant_id='tenant_default' AND user_id='target' AND role_id='role_default_tenant_admin' AND revoked_at IS NULL").fetchone()[0] == 1
        event = connection.execute("SELECT action,outcome,request_id,details_json FROM identity_audit_events WHERE action='administrator.emergency_recovery'").fetchone()
        assert event[0:3] == ("administrator.emergency_recovery", "success", "recovery-request")
        assert '"operation":"emergency_admin_recovery"' in event[3]
        assert '"operator_reference":"INC-RECOVERY-42"' in event[3]
        assert '"grant_source_kind":"migration"' in event[3]
        assert '"grant_source_key":"legacy:target"' in event[3]
        assert '"recovery_source_key":"emergency-recovery:' in event[3]
    finally:
        connection.close()
    with pytest.raises(ValueError, match="already been used"):
        bootstrap_user.emergency_recover(
            "tenant_default", "pc_boot", "https://bootstrap.test", "target-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api",
            authorization_file=approval)


@pytest.mark.parametrize("changes,expected", [
    ({"tenant": "missing"}, "tenant"),
    ({"provider": "missing-provider"}, "provider"),
    ({"subject": "unknown-subject"}, "exactly one"),
])
def test_emergency_recovery_rejects_unknown_or_wrong_target(bootstrap_db, monkeypatch, tmp_path, changes, expected):
    params = {"tenant": "tenant_default", "provider": "pc_boot", "issuer": "https://bootstrap.test",
              "subject": "target-sub", "jwks_url": "https://bootstrap.test/jwks", "audience": "sentinel-api"}
    params.update(changes)
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('target','https://bootstrap.test','target-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','target','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_target','tenant_default','pc_boot','target-sub','target','migration')")
    connection.commit()
    connection.close()
    approval = _recovery_approval(tmp_path, monkeypatch, **params)
    with pytest.raises(ValueError, match=expected):
        bootstrap_user.emergency_recover(
            params["tenant"], params["provider"], params["issuer"], params["subject"],
            jwks_url=params["jwks_url"], audience=params["audience"], authorization_file=approval)


def test_emergency_recovery_rejects_invalid_signature_and_disabled_identity(bootstrap_db, monkeypatch, tmp_path):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('target','https://bootstrap.test','target-sub','disabled')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','target','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_target','tenant_default','pc_boot','target-sub','target','migration')")
    connection.commit()
    connection.close()
    approval = _recovery_approval(tmp_path, monkeypatch, subject="target-sub")
    envelope = json.loads(open(approval).read())
    envelope["signature"] = base64.b64encode(b"invalid-signature").decode()
    tampered = tmp_path / "tampered-approval.json"
    tampered.write_text(json.dumps(envelope))
    with pytest.raises(ValueError, match="authorization is invalid"):
        bootstrap_user.emergency_recover(
            "tenant_default", "pc_boot", "https://bootstrap.test", "target-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", authorization_file=str(tampered))
    with pytest.raises(ValueError, match="Disabled identity"):
        bootstrap_user.emergency_recover(
            "tenant_default", "pc_boot", "https://bootstrap.test", "target-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", authorization_file=approval)
    with pytest.raises(ValueError, match="does not match"):
        bootstrap_user.emergency_recover(
            "tenant_default", "pc_boot", "https://bootstrap.test", "different-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", authorization_file=approval)


@pytest.mark.parametrize("lifecycle,expected", [
    ("identity", "Disabled identity"),
    ("membership", "Disabled identity"),
])
def test_emergency_recovery_rejects_disabled_identity_or_membership(
        bootstrap_db, monkeypatch, tmp_path, lifecycle, expected):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('target','https://bootstrap.test','target-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','target','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_target','tenant_default','pc_boot','target-sub','target','migration')")
    if lifecycle == "identity":
        connection.execute("UPDATE external_identities SET status='blocked' WHERE id='ei_target'")
    else:
        connection.execute("UPDATE tenant_memberships SET status='revoked' WHERE tenant_id='tenant_default' AND user_id='target'")
    connection.commit()
    connection.close()
    approval = _recovery_approval(tmp_path, monkeypatch, subject="target-sub")
    with pytest.raises(ValueError, match=expected):
        bootstrap_user.emergency_recover(
            "tenant_default", "pc_boot", "https://bootstrap.test", "target-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", authorization_file=approval)


def test_emergency_recovery_cannot_select_a_cross_tenant_provider(bootstrap_db, monkeypatch, tmp_path):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_other','Other','active')")
    connection.commit()
    connection.close()
    approval = _recovery_approval(tmp_path, monkeypatch, tenant="tenant_other", subject="target-sub")
    with pytest.raises(ValueError, match="provider"):
        bootstrap_user.emergency_recover(
            "tenant_other", "pc_boot", "https://bootstrap.test", "target-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", authorization_file=approval)


def test_emergency_recovery_rolls_back_on_grant_failure(bootstrap_db, monkeypatch, tmp_path):
    connection = sqlite3.connect(bootstrap_db)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('target','https://bootstrap.test','target-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','target','active')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_target','tenant_default','pc_boot','target-sub','target','migration')")
    connection.execute("CREATE TRIGGER reject_emergency_grant BEFORE INSERT ON membership_role_grants BEGIN SELECT RAISE(ABORT,'injected emergency grant failure'); END")
    connection.commit()
    connection.close()
    approval = _recovery_approval(tmp_path, monkeypatch, subject="target-sub")
    with pytest.raises(sqlite3.IntegrityError, match="injected emergency"):
        bootstrap_user.emergency_recover(
            "tenant_default", "pc_boot", "https://bootstrap.test", "target-sub",
            jwks_url="https://bootstrap.test/jwks", audience="sentinel-api", authorization_file=approval)
    connection = sqlite3.connect(bootstrap_db)
    try:
        assert connection.execute("SELECT status FROM provider_connections WHERE id='pc_boot'").fetchone()[0] == "pending_approval"
        assert connection.execute("SELECT COUNT(*) FROM membership_role_grants WHERE user_id='target'").fetchone()[0] == 0
        assert connection.execute("SELECT action,outcome FROM identity_audit_events ORDER BY rowid DESC LIMIT 1").fetchone() == ("administrator.emergency_recovery", "failure")
    finally:
        connection.close()
