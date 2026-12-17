import sqlite3
import stat

import pytest

from backend.database import migrations
from backend.database.migrations import (
    _migration_1,
    _migration_2,
    _migration_3,
    migrate,
)


def phase3_database(path):
    """Construct a version-3 database to exercise the v4 migration only."""
    connection = phase1_database(path)
    connection.execute("BEGIN IMMEDIATE")
    _migration_2(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(2)")
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")
    _migration_3(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(3)")
    connection.commit()
    return connection


def phase4_database(path):
    """Construct a version-4 database for v5/v6 migration coverage."""
    connection = phase3_database(path)
    connection.execute("BEGIN IMMEDIATE")
    migrations._migration_4(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(4)")
    connection.commit()
    return connection


def phase5_database(path):
    """Construct a version-5 database to exercise the v6 migration only."""
    connection = phase4_database(path)
    connection.execute("BEGIN IMMEDIATE")
    migrations._migration_5(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(5)")
    connection.commit()
    return connection


def legacy_database(path):
    connection = sqlite3.connect(path)
    connection.execute("""CREATE TABLE assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_name TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        asset_type TEXT NOT NULL,
        operating_system TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    connection.execute(
        "INSERT INTO assets(id,asset_name,ip_address,asset_type,operating_system,created_at) VALUES(7,?,?,?,?,?)",
        ("legacy-host", "192.0.2.7", "server", "Ubuntu 24.04", "2025-01-02 03:04:05"),
    )
    connection.commit()
    connection.close()


def phase1_database(path):
    """Construct a version-1 database to exercise the new migration only."""
    legacy_database(path)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    _migration_1(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(1)")
    connection.commit()
    return connection


def test_legacy_assets_are_archived_and_mapped_without_loss(tmp_path):
    path = tmp_path / "legacy.db"
    legacy_database(path)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION

    old = connection.execute("SELECT * FROM assets_legacy_v1 WHERE id=7").fetchone()
    current = connection.execute(
        "SELECT * FROM assets WHERE tenant_id='tenant_default' AND legacy_id=7"
    ).fetchone()
    identifier = connection.execute(
        "SELECT identifier_value FROM asset_identifiers WHERE tenant_id='tenant_default' AND asset_id=? AND identifier_type='ip'",
        ("ast_legacy_7",),
    ).fetchone()
    assert dict(old)["asset_name"] == "legacy-host"
    assert current["id"] == "ast_legacy_7"
    assert current["name"] == old["asset_name"]
    assert current["operating_system"] == old["operating_system"]
    assert current["created_at"] == old["created_at"]
    assert identifier[0] == old["ip_address"]
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    backup_path = path.with_name(path.name + ".pre_migration_v1.backup")
    assert backup_path.exists()
    backup = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
    assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert backup.execute("SELECT id,asset_name FROM assets").fetchall() == [(7, "legacy-host")]
    backup.close()
    connection.close()


def test_phase2a_identity_schema_and_backfills_preserve_existing_rows(tmp_path):
    path = tmp_path / "existing.db"
    connection = phase1_database(path)
    connection.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES('u1','https://idp.test','sub-1','same@example.test','One','active')")
    connection.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES('u2','https://idp.test','sub-2','same@example.test','Two','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','u1','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','u2','active')")
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_other','Other','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_other','u1','active')")
    connection.execute("INSERT INTO audit_events(tenant_id,id,actor_type,actor_id,action,resource_type,outcome) VALUES('tenant_default','existing-audit','system',NULL,'pre_migration','identity','success')")
    role_id = "role_default_read_only"
    connection.execute("INSERT INTO membership_roles(tenant_id,user_id,role_id) VALUES('tenant_default','u1',?)", (role_id,))
    connection.commit()
    original_roles = [tuple(row) for row in connection.execute("SELECT id,tenant_id,name FROM roles ORDER BY id")]
    original_role_permissions = [tuple(row) for row in connection.execute("SELECT role_id,permission_code FROM role_permissions ORDER BY role_id,permission_code")]

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert [row[0] for row in connection.execute("SELECT id FROM users ORDER BY id")] == ["u1", "u2"]
    assert [tuple(row) for row in connection.execute(
        "SELECT id,tenant_id,name FROM roles WHERE name<>'incident_reviewer' ORDER BY id"
    )] == original_roles
    assert connection.execute(
        """SELECT COUNT(*) FROM membership_role_grants g JOIN roles r ON r.id=g.role_id
           WHERE r.name='incident_reviewer'"""
    ).fetchone()[0] == 0
    current_role_permissions = [tuple(row) for row in connection.execute(
        "SELECT role_id,permission_code FROM role_permissions ORDER BY role_id,permission_code"
    )]
    assert set(original_role_permissions).issubset(set(current_role_permissions))
    assert {row for row in current_role_permissions if row[1].startswith("events:")} == {
        ("role_default_security_analyst", "events:read"),
        ("role_default_tenant_admin", "events:read"),
        ("role_default_tenant_admin", "events:replay"),
    }
    assert connection.execute("SELECT COUNT(*) FROM tenant_memberships").fetchone()[0] == 3
    assert connection.execute("SELECT COUNT(*) FROM membership_roles").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM audit_events WHERE id='existing-audit'").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM external_identities WHERE user_id IN ('u1','u2') AND link_method='migration'").fetchone()[0] == 3
    grant = connection.execute("SELECT source_kind,source_key FROM membership_role_grants WHERE user_id='u1'").fetchone()
    assert tuple(grant) == ("migration", "legacy:tenant_default:u1:role_default_read_only")
    assert connection.execute("SELECT COUNT(*) FROM provider_connections WHERE issuer='https://idp.test' AND status='pending_approval'").fetchone()[0] == 2
    assert connection.execute("SELECT COUNT(DISTINCT tenant_id) FROM provider_connections WHERE issuer='https://idp.test'").fetchone()[0] == 2
    assert connection.execute("SELECT COUNT(*) FROM assets WHERE legacy_id=7").fetchone()[0] == 1
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert path.with_name(path.name + ".pre_phase2a.backup").exists()
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert connection.execute("SELECT COUNT(*) FROM external_identities").fetchone()[0] == 3
    assert connection.execute("SELECT COUNT(*) FROM membership_role_grants").fetchone()[0] == 1
    connection.close()


def test_phase2a_tenant_scoped_providers_and_cross_tenant_foreign_keys(tmp_path):
    path = tmp_path / "constraints.db"
    connection = phase1_database(path)
    migrate(connection)
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
    connection.execute("INSERT INTO roles(id,tenant_id,name) VALUES('role_b','tenant_b','reader')")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('u1','https://idp.test','sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','u1','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_b','u1','active')")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('pc_a','tenant_default','A','https://same.test','pending_approval')")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('pc_b','tenant_b','B','https://same.test','pending_approval')")
    connection.execute("INSERT INTO provider_groups(id,tenant_id,provider_connection_id,external_group_id) VALUES('group_a','tenant_default','pc_a','group')")
    connection.execute("INSERT INTO provider_groups(id,tenant_id,provider_connection_id,external_group_id) VALUES('group_b','tenant_b','pc_b','group')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_a','tenant_default','pc_a','sub','u1','migration')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_b','tenant_b','pc_b','sub','u1','migration')")
    try:
        connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('pc_a2','tenant_default','A2','https://same.test','pending_approval')")
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("duplicate issuer within tenant must be rejected")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('pc_a2','tenant_default','A2','https://other.test','pending_approval')")
    connection.execute("INSERT INTO provider_group_role_mappings(id,tenant_id,provider_connection_id,provider_group_id,role_id) VALUES('map_a','tenant_default','pc_a','group_a','role_default_read_only')")
    connection.execute("INSERT INTO provider_group_role_mappings(id,tenant_id,provider_connection_id,provider_group_id,role_id) VALUES('map_b','tenant_b','pc_b','group_b','role_b')")
    try:
        connection.execute("INSERT INTO provider_group_role_mappings(id,tenant_id,provider_connection_id,provider_group_id,role_id) VALUES('bad','tenant_b','pc_a','group_a','role_b')")
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("tenant A group must not map to valid tenant B role")
    run = "run_a"
    connection.execute("INSERT INTO provider_group_sync_runs(id,tenant_id,provider_connection_id,status) VALUES(?,?,?,'running')", (run,'tenant_default','pc_a'))
    try:
        connection.execute("INSERT INTO provider_group_memberships(tenant_id,provider_connection_id,provider_group_id,external_identity_id,last_seen_sync_run_id,active) VALUES('tenant_default','pc_a','group_a','ei_b','run_a',1)")
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("group membership must not cross provider tenant")
    connection.execute("INSERT INTO provider_group_memberships(tenant_id,provider_connection_id,provider_group_id,external_identity_id,last_seen_sync_run_id,active) VALUES('tenant_default','pc_a','group_a','ei_a','run_a',1)")
    session_values = ('sess_a','tenant_default','u1','pc_a','ei_a','2025','2025','2025','2026','2026',b'token',b'csrf')
    connection.execute("INSERT INTO auth_sessions(id,tenant_id,user_id,provider_connection_id,external_identity_id,authenticated_at,last_seen_at,idle_expires_at,absolute_expires_at,created_at,token_hash,csrf_token_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", session_values)
    mismatched_session = ('sess_bad','tenant_default','u1','pc_a2','ei_a','2025','2025','2025','2026','2026',b'bad-token',b'bad-csrf')
    try:
        connection.execute("INSERT INTO auth_sessions(id,tenant_id,user_id,provider_connection_id,external_identity_id,authenticated_at,last_seen_at,idle_expires_at,absolute_expires_at,created_at,token_hash,csrf_token_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", mismatched_session)
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("session provider must match the provider owning its external identity")
    try:
        connection.execute("INSERT INTO auth_session_memberships(session_id,tenant_id,user_id) VALUES('sess_a','tenant_b','u1')")
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("authentication session must not select a different tenant")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key) VALUES('admin_grant','tenant_default','u1','role_default_read_only','administrator','admin:1')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,external_identity_id,provider_connection_id,provider_group_id) VALUES('idp_grant','tenant_default','u1','role_default_read_only','idp_group','group_a','ei_a','pc_a','group_a')")
    connection.execute("UPDATE membership_role_grants SET revoked_at='2025',revoked_by='u1' WHERE id='idp_grant'")
    assert connection.execute("SELECT revoked_at FROM membership_role_grants WHERE id='admin_grant'").fetchone()[0] is None
    assert connection.execute("SELECT revoked_at FROM membership_role_grants WHERE id='idp_grant'").fetchone()[0] == '2025'
    connection.rollback()
    connection.close()


def test_phase2a_identity_audit_is_append_only_and_migration_rolls_back(tmp_path):
    path = tmp_path / "rollback.db"
    connection = phase1_database(path)
    migrate(connection)

    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('audit_user','https://audit.test','audit-sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','audit_user','active')")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('audit_pc_a','tenant_default','Audit A','https://audit-a.test','pending_approval')")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES('audit_pc_b','tenant_default','Audit B','https://audit-b.test','pending_approval')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('audit_ei_a','tenant_default','audit_pc_a','audit-sub','audit_user','verified_flow')")

    connection.execute("INSERT INTO identity_audit_events(id,tenant_id,provider_connection_id,external_identity_id,action,outcome) VALUES('evt_valid','tenant_default','audit_pc_a','audit_ei_a','valid_pair','success')")
    try:
        connection.execute("INSERT INTO identity_audit_events(id,tenant_id,provider_connection_id,external_identity_id,action,outcome) VALUES('evt_mismatch','tenant_default','audit_pc_b','audit_ei_a','mismatched_pair','success')")
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("audit event provider must match the provider owning its external identity")

    # The separate foreign keys continue validating the non-NULL reference;
    # SQLite skips the composite provider/identity check when either is NULL.
    connection.execute("INSERT INTO identity_audit_events(id,tenant_id,provider_connection_id,external_identity_id,action,outcome) VALUES('evt_provider_only','tenant_default','audit_pc_b',NULL,'provider_only','success')")
    connection.execute("INSERT INTO identity_audit_events(id,tenant_id,provider_connection_id,external_identity_id,action,outcome) VALUES('evt_identity_only','tenant_default',NULL,'audit_ei_a','identity_only','success')")
    connection.execute("INSERT INTO identity_audit_events(id,tenant_id,action,outcome) VALUES('evt','tenant_default','test','success')")
    connection.commit()
    for statement in ("UPDATE identity_audit_events SET action='changed' WHERE id='evt'",
                      "DELETE FROM identity_audit_events WHERE id='evt'"):
        try:
            connection.execute(statement)
        except sqlite3.IntegrityError:
            connection.rollback()
        else:
            raise AssertionError("identity audit must be append-only")

    connection.close()
    # A v1 database with an invalid identity must fail atomically.
    bad_path = tmp_path / "invalid-identity.db"
    connection = phase1_database(bad_path)
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('bad','', 'sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','bad','active')")
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('orphan','https://idp.test','orphan-sub','active')")
    connection.commit()
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "issuer/subject is empty" in str(exc)
    else:
        raise AssertionError("invalid identity data must abort migration")
    assert connection.execute("SELECT COUNT(*) FROM schema_migrations WHERE version=2").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='external_identities'").fetchone()[0] == 0
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    connection.close()


def test_user_without_membership_is_preserved_without_invented_tenant(tmp_path):
    path = tmp_path / "orphan-user.db"
    connection = phase1_database(path)
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('orphan','https://idp.test','orphan-sub','active')")
    connection.commit()
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert connection.execute("SELECT COUNT(*) FROM users WHERE id='orphan'").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM external_identities WHERE user_id='orphan'").fetchone()[0] == 0
    exception = connection.execute("SELECT reason FROM identity_migration_exceptions WHERE user_id='orphan'").fetchone()
    assert "no tenant membership" in exception[0]
    assert connection.execute("SELECT COUNT(*) FROM provider_connections").fetchone()[0] == 0
    connection.close()


def test_v3_provider_auth_configuration_constraints_and_backup_restore(tmp_path):
    path = tmp_path / "v3-populated.db"
    connection = phase1_database(path)
    connection.execute("INSERT INTO users(id,issuer,subject,status) VALUES('u1','https://issuer.test','sub','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','u1','active')")
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")
    _migration_2(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(2)")
    connection.commit()
    pre_migration_dump = tuple(connection.iterdump())
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    columns = {row[1] for row in connection.execute("PRAGMA table_info(provider_connections)")}
    assert {"audience", "bootstrap_subject"} <= columns
    migrated = connection.execute("SELECT status,audience,jwks_url FROM provider_connections").fetchone()
    assert tuple(migrated) == ("pending_approval", None, None)
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'provider_connections_%'").fetchone()[0] == 3

    try:
        connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,status,approved_by,approved_at) VALUES('bad','tenant_default','Bad','https://bad.test','active','u1',CURRENT_TIMESTAMP)")
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("active provider without JWKS and audience must be rejected")

    backup_path = path.with_name(path.name + ".pre_v3.backup")
    assert backup_path.exists()
    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    backup = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
    assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert backup.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 2
    assert tuple(backup.iterdump()) == pre_migration_dump
    restore_path = tmp_path / "restore.db"
    restore = sqlite3.connect(restore_path)
    backup.backup(restore)
    restore.close()
    backup.close()
    restored = sqlite3.connect(restore_path)
    assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert restored.execute("SELECT COUNT(*) FROM provider_connections WHERE status='pending_approval'").fetchone()[0] == 1
    restored.close()
    connection.close()


def test_empty_database_migrates_explicitly_to_v3(tmp_path):
    path = tmp_path / "empty.db"
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert [row[0] for row in connection.execute("SELECT version FROM schema_migrations ORDER BY version")] == list(range(1, migrations.LATEST_SCHEMA_VERSION + 1))
    assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    assert connection.execute("SELECT id FROM tenants").fetchone()[0] == "tenant_default"
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v8_failure_rolls_back_relationship_schema_and_version(tmp_path, monkeypatch):
    from backend.database import migrations

    connection = sqlite3.connect(tmp_path / "v8-rollback.db")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    for version in range(1, 8):
        connection.execute("BEGIN IMMEDIATE")
        getattr(migrations, f"_migration_{version}")(connection)
        connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        connection.commit()

    original = migrations._migration_8

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("controlled v8 failure")

    monkeypatch.setattr(migrations, "_migration_8", fail_after_ddl)
    with pytest.raises(RuntimeError, match="controlled v8 failure"):
        migrate(connection)
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='detection_alert_findings'"
    ).fetchone() is None
    assert connection.execute(
        "SELECT MAX(version) FROM schema_migrations"
    ).fetchone()[0] == 7
    connection.close()


def test_v9_failure_rolls_back_status_guard_and_timestamp(tmp_path, monkeypatch):
    connection = sqlite3.connect(tmp_path / "v9-rollback.db")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    for version in range(1, 9):
        connection.execute("BEGIN IMMEDIATE")
        getattr(migrations, f"_migration_{version}")(connection)
        connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        connection.commit()

    original = migrations._migration_9

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("controlled v9 failure")

    monkeypatch.setattr(migrations, "_migration_9", fail_after_ddl)
    with pytest.raises(RuntimeError, match="controlled v9 failure"):
        migrate(connection)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(findings)")}
    assert "status_changed_at" not in columns
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='finding_status_guard'"
    ).fetchone() is None
    assert connection.execute(
        "SELECT MAX(version) FROM schema_migrations"
    ).fetchone()[0] == 8
    connection.close()


def test_v9_upgrade_backfills_existing_finding_state_timestamp(tmp_path):
    connection = sqlite3.connect(tmp_path / "v9-upgrade.db")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    for version in range(1, 9):
        connection.execute("BEGIN IMMEDIATE")
        getattr(migrations, f"_migration_{version}")(connection)
        connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        connection.commit()
    connection.execute(
        """INSERT INTO findings
           (tenant_id,finding_id,schema_version,finding_type,status,created_at,
            last_evaluated_at,producer,detector,detector_version,execution_id,source_json,
            summary,severity_json,confidence_json,idempotency_key,evidence_refs_json,
            rationale_json,retention_json)
           VALUES('tenant_default','fin_v9_existing','1.0.0','legacy.rule','active',
                  '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','legacy','rule','1',NULL,
                  '{}','existing','{}',NULL,'event:v9','[]','{}',NULL)"""
    )
    connection.execute(
        """INSERT INTO finding_transitions
           (tenant_id,transition_id,finding_id,from_status,to_status,actor_type,actor_id,
            reason,authorization_ref,occurred_at)
           VALUES('tenant_default','ftr_v9_existing','fin_v9_existing','new','active',
                  'user','user_a','legacy transition','legacy-request','2026-01-02T00:00:00Z')"""
    )
    connection.commit()

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    row = connection.execute(
        "SELECT status,status_changed_at FROM findings WHERE finding_id='fin_v9_existing'"
    ).fetchone()
    assert tuple(row) == ("active", "2026-01-02T00:00:00Z")
    try:
        connection.execute(
            "UPDATE findings SET status='resolved',status_changed_at='2026-01-03T00:00:00Z' "
            "WHERE finding_id='fin_v9_existing'"
        )
    except sqlite3.IntegrityError:
        connection.rollback()
    else:
        raise AssertionError("v9 guard allowed a legacy finding update without fresh audit")
    assert connection.execute(
        "SELECT status FROM findings WHERE finding_id='fin_v9_existing'"
    ).fetchone()[0] == "active"
    connection.close()


def test_v10_upgrade_from_v9_replaces_finding_authorization_guard(tmp_path):
    connection = phase1_database(tmp_path / "v10-upgrade.db")
    for version in range(2, 10):
        connection.execute("BEGIN IMMEDIATE")
        getattr(migrations, f"_migration_{version}")(connection)
        connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        connection.commit()

    assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 9
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert [row[0] for row in connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version"
    )] == list(range(1, migrations.LATEST_SCHEMA_VERSION + 1))
    trigger_sql = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='finding_status_guard'"
    ).fetchone()[0]
    assert "membership_role_grants" in trigger_sql
    assert "g.revoked_at IS NULL" in trigger_sql
    assert "membership_roles" not in trigger_sql
    connection.close()


def test_v10_failure_rolls_back_replacement_guard_and_version(tmp_path, monkeypatch):
    connection = phase1_database(tmp_path / "v10-rollback.db")
    for version in range(2, 10):
        connection.execute("BEGIN IMMEDIATE")
        getattr(migrations, f"_migration_{version}")(connection)
        connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        connection.commit()

    original = migrations._migration_10

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("controlled v10 failure")

    monkeypatch.setattr(migrations, "_migration_10", fail_after_ddl)
    with pytest.raises(RuntimeError, match="controlled v10 failure"):
        migrate(connection)
    assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 9
    trigger_sql = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='finding_status_guard'"
    ).fetchone()[0]
    assert "membership_roles" in trigger_sql
    assert "membership_role_grants" not in trigger_sql
    connection.close()


def test_v3_refuses_to_overwrite_a_mismatching_backup(tmp_path):
    path = tmp_path / "no-overwrite.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE source_data(value TEXT)")
    connection.execute("INSERT INTO source_data VALUES('original')")
    connection.commit()
    backup_path = path.with_name(path.name + ".pre_v3.backup")
    backup = sqlite3.connect(backup_path)
    backup.execute("CREATE TABLE preserve_me(value TEXT)")
    backup.execute("INSERT INTO preserve_me VALUES('do not replace')")
    backup.commit()
    backup.close()
    try:
        migrations._verified_v3_backup(connection)
    except RuntimeError as exc:
        assert "differs from database" in str(exc)
    else:
        raise AssertionError("mismatching existing backup must stop migration")
    backup = sqlite3.connect(backup_path)
    assert backup.execute("SELECT value FROM preserve_me").fetchone()[0] == "do not replace"
    backup.close()
    connection.close()


def test_v3_failure_rolls_back_schema_and_migration_record(tmp_path, monkeypatch):
    path = tmp_path / "v3-failure.db"
    connection = phase1_database(path)
    original = migrations._migration_3

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("injected v3 failure")

    monkeypatch.setattr(migrations, "_migration_3", fail_after_ddl)
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "injected v3 failure" in str(exc)
    else:
        raise AssertionError("injected migration failure must propagate")
    assert [row[0] for row in connection.execute("SELECT version FROM schema_migrations ORDER BY version")] == [1, 2]
    columns = {row[1] for row in connection.execute("PRAGMA table_info(provider_connections)")}
    assert "audience" not in columns
    assert connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'provider_connections_%'").fetchone()[0] == 0
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_unknown_legacy_schema_fails_without_renaming(tmp_path):
    path = tmp_path / "bad.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE assets(id INTEGER PRIMARY KEY, unexpected TEXT)")
    connection.commit()
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "Unrecognized legacy assets schema" in str(exc)
    else:
        raise AssertionError("migration should reject unknown schema")
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets'"
    ).fetchone()
    assert not connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets_legacy_v1'"
    ).fetchone()
    connection.close()


def test_mismatched_existing_backup_is_never_overwritten(tmp_path):
    path = tmp_path / "changed.db"
    legacy_database(path)
    backup_path = path.with_name(path.name + ".pre_migration_v1.backup")
    source = sqlite3.connect(path)
    backup = sqlite3.connect(backup_path)
    source.backup(backup)
    backup.close()
    source.execute("UPDATE assets SET asset_name='changed-after-backup' WHERE id=7")
    source.commit()
    try:
        migrate(source)
    except RuntimeError as exc:
        assert "Existing backup does not match" in str(exc)
    else:
        raise AssertionError("migration should refuse a stale backup")
    assert source.execute("SELECT asset_name FROM assets WHERE id=7").fetchone()[0] == "changed-after-backup"
    assert source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets_legacy_v1'").fetchone() is None
    source.close()


def test_migration4_adds_tenant_scoped_event_schema_and_permissions(tmp_path):
    path = tmp_path / "events.db"
    connection = phase1_database(path)
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version"
    ).fetchall()[-1][0] == migrations.LATEST_SCHEMA_VERSION
    assert [row[0] for row in connection.execute(
        "SELECT permission_code FROM role_permissions WHERE role_id='role_default_tenant_admin' AND permission_code LIKE 'events:%' ORDER BY permission_code"
    ).fetchall()] == ["events:read", "events:replay"]
    assert [row[0] for row in connection.execute(
        "SELECT permission_code FROM role_permissions WHERE role_id='role_default_security_analyst' AND permission_code LIKE 'events:%'"
    ).fetchall()] == ["events:read"]
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
    connection.execute(
        """INSERT INTO event_workloads
           (tenant_id,workload_id,source_id,source_instance_id,source_product,
            source_product_version,connector_id,status,created_at,created_by)
           VALUES('tenant_default','wli_a','src_a','instance_a','product-a','1','con_a','active','2026-01-01T00:00:00Z','operator:test')"""
    )
    connection.execute(
        """INSERT INTO event_workload_keys
           (tenant_id,key_id,workload_id,public_key,status,not_before,expires_at,created_at)
           VALUES('tenant_default','wlk_a','wli_a',zeroblob(32),'active','2026-01-01T00:00:00Z','2027-01-01T00:00:00Z','2026-01-01T00:00:00Z')"""
    )
    try:
        connection.execute(
            """INSERT INTO event_workload_keys
               (tenant_id,key_id,workload_id,public_key,status,not_before,expires_at,created_at)
               VALUES('tenant_b','wlk_bad','wli_a',zeroblob(32),'active','2026-01-01T00:00:00Z','2027-01-01T00:00:00Z','2026-01-01T00:00:00Z')"""
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("workload keys must not reference a workload from another tenant")
    trigger_names = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger'"
    )}
    assert {"security_events_no_update", "security_events_no_delete",
            "raw_event_payloads_no_update", "raw_event_payloads_no_delete",
            "event_workloads_identity_immutable",
            "event_workload_keys_identity_immutable"}.issubset(trigger_names)
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v4_backup_created_verified_and_never_overwritten(tmp_path):
    path = tmp_path / "v4-backup.db"
    connection = phase3_database(path)
    backup_path = path.with_name(path.name + ".pre_v4.backup")
    assert not backup_path.exists()

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert backup_path.exists()
    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    backup = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
    try:
        assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert backup.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 3
        assert backup.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('event_workloads','security_events')"
        ).fetchone()[0] == 0
    finally:
        backup.close()

    original = backup_path.read_bytes()
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert backup_path.read_bytes() == original
    connection.close()


def test_v4_refuses_to_overwrite_a_mismatching_backup(tmp_path):
    path = tmp_path / "v4-stale-backup.db"
    connection = phase3_database(path)
    backup_path = path.with_name(path.name + ".pre_v4.backup")
    stale = sqlite3.connect(backup_path)
    stale.execute("CREATE TABLE preserve_me(value TEXT)")
    stale.execute("INSERT INTO preserve_me VALUES('do not replace')")
    stale.commit()
    stale.close()
    try:
        migrations._verified_v4_backup(connection)
    except RuntimeError as exc:
        assert "differs from database" in str(exc)
    else:
        raise AssertionError("mismatching existing pre-v4 backup must stop migration")
    backup = sqlite3.connect(backup_path)
    try:
        assert backup.execute("SELECT value FROM preserve_me").fetchone()[0] == "do not replace"
    finally:
        backup.close()
    connection.close()


def test_v4_failure_rolls_back_schema_and_migration_record(tmp_path, monkeypatch):
    path = tmp_path / "v4-failure.db"
    connection = phase3_database(path)
    original = migrations._migration_4

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("injected v4 failure")

    monkeypatch.setattr(migrations, "_migration_4", fail_after_ddl)
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "injected v4 failure" in str(exc)
    else:
        raise AssertionError("injected migration failure must propagate")
    assert [row[0] for row in connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version")] == [1, 2, 3]
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'event%'")}
    tables |= {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE name='security_events' OR name='raw_event_payloads'")}
    assert not tables & {"event_workloads", "event_workload_keys", "event_workload_nonces",
                         "security_events", "raw_event_payloads"}
    assert connection.execute(
        "SELECT COUNT(*) FROM permissions WHERE code LIKE 'events:%'").fetchone()[0] == 0
    assert connection.execute(
        "SELECT COUNT(*) FROM role_permissions WHERE permission_code LIKE 'events:%'").fetchone()[0] == 0
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v5_backup_created_verified_and_never_overwritten(tmp_path):
    path = tmp_path / "v5-backup.db"
    connection = phase4_database(path)
    backup_path = path.with_name(path.name + ".pre_v5.backup")
    assert not backup_path.exists()

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert backup_path.exists()
    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    backup = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
    try:
        assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert backup.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 4
        assert backup.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('detection_alerts','detection_alert_transitions')"
        ).fetchone()[0] == 0
    finally:
        backup.close()

    original = backup_path.read_bytes()
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert backup_path.read_bytes() == original
    connection.close()


def test_v5_refuses_to_overwrite_a_mismatching_backup(tmp_path):
    path = tmp_path / "v5-stale-backup.db"
    connection = phase4_database(path)
    backup_path = path.with_name(path.name + ".pre_v5.backup")
    stale = sqlite3.connect(backup_path)
    stale.execute("CREATE TABLE preserve_me(value TEXT)")
    stale.execute("INSERT INTO preserve_me VALUES('do not replace')")
    stale.commit()
    stale.close()
    try:
        migrations._verified_v5_backup(connection)
    except RuntimeError as exc:
        assert "differs from database" in str(exc)
    else:
        raise AssertionError("mismatching existing pre-v5 backup must stop migration")
    backup = sqlite3.connect(backup_path)
    try:
        assert backup.execute("SELECT value FROM preserve_me").fetchone()[0] == "do not replace"
    finally:
        backup.close()
    connection.close()


def test_v5_failure_rolls_back_schema_and_migration_record(tmp_path, monkeypatch):
    path = tmp_path / "v5-failure.db"
    connection = phase4_database(path)
    original = migrations._migration_5

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("injected v5 failure")

    monkeypatch.setattr(migrations, "_migration_5", fail_after_ddl)
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "injected v5 failure" in str(exc)
    else:
        raise AssertionError("injected migration failure must propagate")
    assert [row[0] for row in connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version")] == [1, 2, 3, 4]
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE name LIKE 'detection%'")}
    assert not tables & {"detection_alerts", "detection_alert_transitions"}
    assert connection.execute(
        "SELECT COUNT(*) FROM permissions WHERE code LIKE 'alerts:%'").fetchone()[0] == 0
    assert connection.execute(
        "SELECT COUNT(*) FROM role_permissions WHERE permission_code LIKE 'alerts:%'").fetchone()[0] == 0
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v5_alert_constraints_and_append_only_transitions(tmp_path):
    path = tmp_path / "v5-constraints.db"
    connection = phase4_database(path)
    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
    connection.execute(
        """INSERT INTO event_workloads
           (tenant_id,workload_id,source_id,source_instance_id,source_product,
            connector_id,status,created_at,created_by)
           VALUES('tenant_default','wli_v5','src_v5','inst_v5','product-v5','con_v5','active','2026','operator:test')"""
    )
    connection.execute(
        """INSERT INTO raw_event_payloads(tenant_id,evidence_id,body,sha256,collected_at,retention_class)
           VALUES('tenant_default','evd_v5',zeroblob(1),?,'2026','security_telemetry_default')""",
        ("a" * 64,),
    )
    event_columns = """(tenant_id,event_id,ingestion_id,record_kind,workload_id,source_id,
        source_instance_id,source_product,connector_id,idempotency_key,time_quality,
        observed_at,ingested_at,correlation_id,schema_version,normalizer_version,
        original_source_json,provenance_json,retention_class,payload_json,raw_payload_ref,
        content_sha256)"""
    connection.execute(
        f"INSERT INTO security_events {event_columns} "
        "VALUES('tenant_default','evt_v5','ing_v5','normalized','wli_v5','src_v5','inst_v5',"
        "'product-v5','con_v5','idem-v5','source','2026','2026','req_v5','1.0.0','sentinel-generic-source/1',"
        "'{}','{}','security_telemetry_default','{}','evd_v5','" + "b" * 64 + "')"
    )
    connection.execute(
        "INSERT INTO detection_alerts "
        "(tenant_id,alert_id,rule_id,rule_version,event_id,ingestion_id,source_event_id,"
        "severity,status,detected_at,rationale_json,evidence_json) "
        "VALUES('tenant_default','alr_v5','drl_x',1,'evt_v5','ing_v5','src-evt-1','medium',"
        "'new','2026','{}','{}')"
    )
    try:
        # Same rule + same event is rejected by the uniqueness constraint.
        connection.execute(
            "INSERT INTO detection_alerts "
            "(tenant_id,alert_id,rule_id,rule_version,event_id,ingestion_id,source_event_id,"
            "severity,status,detected_at,rationale_json,evidence_json) "
            "VALUES('tenant_default','alr_v5b','drl_x',1,'evt_v5','ing_v5','src-evt-1','medium',"
            "'new','2026','{}','{}')"
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("duplicate alert for same event and rule must be rejected")
    try:
        # Alerts must reference an accepted event of the same tenant.
        connection.execute(
            "INSERT INTO detection_alerts "
            "(tenant_id,alert_id,rule_id,rule_version,event_id,ingestion_id,source_event_id,"
            "severity,status,detected_at,rationale_json,evidence_json) "
            "VALUES('tenant_b','alr_v5c','drl_x',1,'evt_v5','ing_v5','src-evt-1','medium',"
            "'new','2026','{}','{}')"
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("alert must not reference another tenant's event")
    try:
        connection.execute(
            "INSERT INTO detection_alerts "
            "(tenant_id,alert_id,rule_id,rule_version,event_id,ingestion_id,source_event_id,"
            "severity,status,detected_at,rationale_json,evidence_json) "
            "VALUES('tenant_default','alr_v5d','drl_x',1,'evt_v5','ing_v5','src-evt-1','bogus',"
            "'new','2026','{}','{}')"
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("uncontrolled alert severity must be rejected")
    connection.execute(
        "INSERT INTO detection_alert_transitions "
        "(tenant_id,alert_id,transition_id,from_status,to_status,actor_type,actor_id,"
        "reason,occurred_at) VALUES('tenant_default','alr_v5','trn_v5',NULL,'new','system','engine','opened','2026')"
    )
    for statement in ("UPDATE detection_alert_transitions SET reason='changed' WHERE transition_id='trn_v5'",
                      "DELETE FROM detection_alert_transitions WHERE transition_id='trn_v5'"):
        try:
            connection.execute(statement)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("alert transitions must be append-only")
    try:
        connection.execute(
            "INSERT INTO detection_alert_transitions "
            "(tenant_id,alert_id,transition_id,from_status,to_status,actor_type,actor_id,"
            "reason,occurred_at) VALUES('tenant_b','alr_v5','trn_v5b','new','acknowledged','user','x','cross','2026')"
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("transition history must not cross tenants")
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v6_outbox_migration_preserves_v5_events_and_adds_constraints(tmp_path):
    path = tmp_path / "v6-preserve.db"
    connection = phase5_database(path)
    connection.execute(
        """INSERT INTO event_workloads
           (tenant_id,workload_id,source_id,source_instance_id,source_product,
            connector_id,status,created_at,created_by)
           VALUES('tenant_default','wli_v6','src_v6','inst_v6','product-v6',
                  'con_v6','active','2026-01-01','operator:test')"""
    )
    connection.execute(
        """INSERT INTO raw_event_payloads
           (tenant_id,evidence_id,body,sha256,collected_at,retention_class)
           VALUES('tenant_default','evd_v6',zeroblob(1),?,'2026-01-01','default')""",
        ("a" * 64,),
    )
    connection.execute(
        """INSERT INTO security_events
           (tenant_id,event_id,ingestion_id,record_kind,workload_id,source_id,
            source_instance_id,source_product,connector_id,idempotency_key,
            time_quality,observed_at,ingested_at,correlation_id,schema_version,
            normalizer_version,original_source_json,provenance_json,retention_class,
            payload_json,raw_payload_ref,content_sha256)
           VALUES('tenant_default','evt_v6','ing_v6','normalized','wli_v6','src_v6',
             'inst_v6','product-v6','con_v6','idem-v6','unknown','2026-01-01',
             '2026-01-01','req_v6','1.0.0','normalizer/1','{}','{}','default',
             '{}','evd_v6',?)""",
        ("b" * 64,),
    )
    connection.commit()

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION
    assert [r[0] for r in connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version")] == list(range(1, migrations.LATEST_SCHEMA_VERSION + 1))
    assert [r[0] for r in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name IN ('findings','finding_transitions') ORDER BY name")] == [
            "finding_transitions", "findings",
        ]
    assert tuple(connection.execute(
        "SELECT event_id,payload_json FROM security_events WHERE event_id='evt_v6'"
    ).fetchone()) == ("evt_v6", "{}")
    assert connection.execute("SELECT COUNT(*) FROM event_outbox").fetchone()[0] == 0
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    backup_path = path.with_name(path.name + ".pre_v6.backup")
    backup = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
    try:
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
        assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert backup.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 5
        assert backup.execute("SELECT event_id FROM security_events WHERE event_id='evt_v6'").fetchone()[0] == "evt_v6"
        assert backup.execute("SELECT name FROM sqlite_master WHERE name='event_outbox'").fetchone() is None
    finally:
        backup.close()

    connection.execute(
        """INSERT INTO event_outbox
           (tenant_id,outbox_id,event_id,schema_version,canonical_payload_ref,
            canonical_event_json,status,created_at,available_at)
           VALUES('tenant_default','obx_valid','evt_v6','sentinel.security-event/1.0.0',
                  'evt_v6','{}','pending','2026','2026')"""
    )
    connection.execute(
        """INSERT INTO event_outbox_history
           (tenant_id,transition_id,outbox_id,from_status,to_status,reason,occurred_at)
           VALUES('tenant_default','obt_valid','obx_valid',NULL,'pending','accepted','2026')"""
    )
    try:
        connection.execute(
            "UPDATE event_outbox SET status='completed',completed_at='2026' WHERE outbox_id='obx_valid'"
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("outbox must reject invalid state transitions")
    for statement in (
        "UPDATE event_outbox SET canonical_event_json='changed' WHERE outbox_id='obx_valid'",
        "DELETE FROM event_outbox WHERE outbox_id='obx_valid'",
        "UPDATE event_outbox_history SET reason='changed' WHERE transition_id='obt_valid'",
        "DELETE FROM event_outbox_history WHERE transition_id='obt_valid'",
    ):
        try:
            connection.execute(statement)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("outbox identity/history must be append-only")
    try:
        connection.execute(
            """INSERT INTO event_outbox
               (tenant_id,outbox_id,event_id,schema_version,canonical_payload_ref,
                canonical_event_json,status,created_at,available_at)
               VALUES('tenant_default','obx_invalid','missing','sentinel.security-event/1.0.0',
                      'missing','{}','pending','2026','2026')"""
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("outbox must reference a tenant event")
    connection.close()


def test_v6_migration_failure_rolls_back_all_outbox_objects(tmp_path, monkeypatch):
    connection = phase5_database(tmp_path / "v6-failure.db")
    original = migrations._migration_6

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("injected v6 failure")

    monkeypatch.setattr(migrations, "_migration_6", fail_after_ddl)
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "injected v6 failure" in str(exc)
    else:
        raise AssertionError("injected v6 migration failure must propagate")
    assert [r[0] for r in connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version")] == [1, 2, 3, 4, 5]
    names = {r[0] for r in connection.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table','index','trigger')")}
    assert not any(name.startswith("event_outbox") for name in names)
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v7_migration_failure_rolls_back_findings_objects(tmp_path, monkeypatch):
    connection = phase5_database(tmp_path / "v7-failure.db")
    migrations._verified_v6_backup(connection)
    connection.execute("BEGIN IMMEDIATE")
    migrations._migration_6(connection)
    connection.execute("INSERT INTO schema_migrations(version) VALUES(6)")
    connection.commit()
    original = migrations._migration_7

    def fail_after_ddl(conn):
        original(conn)
        raise RuntimeError("injected v7 failure")

    monkeypatch.setattr(migrations, "_migration_7", fail_after_ddl)
    try:
        migrate(connection)
    except RuntimeError as exc:
        assert "injected v7 failure" in str(exc)
    else:
        raise AssertionError("injected v7 migration failure must propagate")
    assert [r[0] for r in connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version"
    )] == [1, 2, 3, 4, 5, 6]
    tables = {r[0] for r in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "findings" not in tables and "finding_transitions" not in tables
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v23_rollback_and_retry_preserve_v22_foundation(tmp_path, monkeypatch):
    connection = sqlite3.connect(tmp_path / "investigation-drafts.db")
    install_drafts = migrations._migration_23

    def fail_after_schema(conn):
        install_drafts(conn)
        raise RuntimeError("injected case migration failure")

    with monkeypatch.context() as context:
        context.setattr(migrations, "_migration_23", fail_after_schema)
        with pytest.raises(RuntimeError, match="case migration failure"):
            migrate(connection)
    assert connection.execute("SELECT max(version) FROM schema_migrations").fetchone()[0] == 22
    assert connection.execute(
        "SELECT name FROM sqlite_master WHERE name='investigation_cases'"
    ).fetchone() is None
    assert connection.execute("SELECT code FROM permissions WHERE code='cases:create'").fetchone() is None
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('retained_tenant','V22 tenant','active')")
    connection.commit()

    assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION == migrate(connection)
    assert connection.execute("SELECT name FROM tenants WHERE id='retained_tenant'").fetchone()[0] == "V22 tenant"
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()


def test_v23_draft_survives_disposition_and_response_ledger_upgrade(tmp_path, monkeypatch):
    with sqlite3.connect(tmp_path / "case-ledger.db") as connection:
        def stop_at_v23(conn):
            raise RuntimeError("stop at v23")

        with monkeypatch.context() as patch:
            patch.setattr(migrations, "_migration_24", stop_at_v23)
            with pytest.raises(RuntimeError, match="stop at v23"):
                migrate(connection)
        assert connection.execute("SELECT max(version) FROM schema_migrations").fetchone()[0] == 23
        connection.execute(
            "INSERT INTO users(id,issuer,subject,email,display_name,status) "
            "VALUES('analyst','https://issuer.test','analyst','analyst@test','Analyst','active')"
        )
        connection.execute(
            "INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','analyst','active')"
        )
        draft = ("tenant_default", "cas_retained", "Retained draft", "analyst", "2026-12-10T00:00:00Z")
        connection.execute("INSERT INTO investigation_cases VALUES(?,?,?,?,?)", draft)
        connection.commit()

        install_ledger = migrations._migration_25

        def fail_after_ledger(conn):
            install_ledger(conn)
            raise RuntimeError("controlled ledger migration failure")

        with monkeypatch.context() as patch:
            patch.setattr(migrations, "_migration_25", fail_after_ledger)
            with pytest.raises(RuntimeError, match="controlled ledger migration failure"):
                migrate(connection)
        assert connection.execute("SELECT max(version) FROM schema_migrations").fetchone()[0] == 24
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name='response_recommendations'"
        ).fetchone() is None
        assert migrate(connection) == migrations.LATEST_SCHEMA_VERSION == migrate(connection)
        assert connection.execute("SELECT * FROM investigation_cases").fetchone() == draft
        assert connection.execute("SELECT count(*) FROM investigation_case_state").fetchone()[0] == 0
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
