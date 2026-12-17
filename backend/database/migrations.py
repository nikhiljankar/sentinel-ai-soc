"""Small, ordered SQLite migrations; each migration runs in one transaction."""

import os
import sqlite3
import hashlib
import re
from pathlib import Path

from backend.database.capability_schema import install_capability_schema
from backend.database.connection import get_connection, transaction
from backend.response.schema import install_response_ledger

_ASSET_TYPES = (
    ("server", "Server"), ("endpoint", "Endpoint"), ("laptop", "Laptop"),
    ("desktop", "Desktop"), ("network_device", "Network device"),
    ("application", "Application"), ("database", "Database"),
    ("cloud_resource", "Cloud resource"), ("identity", "Identity"),
    ("software", "Software"), ("ot_ics", "OT/ICS asset"), ("other", "Other"),
    ("cloud_instance", "Cloud instance"),
)
_RELATIONSHIPS = (
    ("runs_on", "runs_on", "Runs on"),
    ("hosted_in", "hosts", "Hosted in"),
    ("depends_on", "required_by", "Depends on"),
    ("connects_to", "connects_to", "Connects to"),
    ("contains", "contained_by", "Contains"),
    ("owned_by", "owns", "Owned by"),
    ("hosts", "hosted_in", "Hosts"),
    ("required_by", "depends_on", "Required by"),
    ("contained_by", "contains", "Contained by"),
    ("owns", "owned_by", "Owns"),
)
_PERMISSIONS = (
    "assets:read", "assets:create", "assets:update", "assets:retire",
    "assets:manage_relationships", "members:read", "members:manage",
    "roles:manage", "audit:read", "tenant:manage",
)

LATEST_SCHEMA_VERSION = 32
_ROLES = {
    "tenant_admin": _PERMISSIONS,
    "security_analyst": ("assets:read", "assets:create", "assets:update", "assets:manage_relationships", "members:read"),
    "asset_manager": ("assets:read", "assets:create", "assets:update", "assets:retire", "assets:manage_relationships"),
    "read_only": ("assets:read", "members:read"),
}


def _table_exists(connection, table):
    if hasattr(connection, "table_exists"):
        return connection.table_exists(table)
    return connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


def _verified_backup(connection):
    if getattr(connection, "dialect", None) == "postgresql":
        return
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError("Cannot migrate the legacy database without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(source.name + ".pre_migration_v1.backup")
    if not _table_exists(connection, "assets"):
        return
    columns = {r[1] for r in connection.execute("PRAGMA table_info(assets)")}
    required = {"id", "asset_name", "ip_address", "asset_type", "operating_system", "created_at"}
    if not required.issubset(columns):
        raise RuntimeError("Unrecognized legacy assets schema; refusing migration")
    if not backup.exists():
        destination = __import__("sqlite3").connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
        os.chmod(backup, 0o600)
    else:
        os.chmod(backup, 0o600)
    backup_connection = __import__("sqlite3").connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Legacy database backup failed SQLite integrity check")
        if not _table_exists(backup_connection, "assets"):
            raise RuntimeError("Legacy database backup does not contain assets")
        source_rows = [tuple(row) for row in connection.execute(
            "SELECT id,asset_name,ip_address,asset_type,operating_system,created_at FROM assets ORDER BY id"
        )]
        backup_rows = [tuple(row) for row in backup_connection.execute(
            "SELECT id,asset_name,ip_address,asset_type,operating_system,created_at FROM assets ORDER BY id"
        )]
        if source_rows != backup_rows:
            raise RuntimeError("Existing backup does not match legacy assets; refusing migration")
    finally:
        backup_connection.close()


def _migration_1(connection):
    # Explicitly preserve the integer-keyed source table before creating the
    # replacement. Its rows remain available in assets_legacy_v1 for audit/rollback.
    if _table_exists(connection, "assets"):
        columns = {r[1] for r in connection.execute("PRAGMA table_info(assets)")}
        required = {"id", "asset_name", "ip_address", "asset_type", "operating_system", "created_at"}
        if not required.issubset(columns):
            raise RuntimeError("Unrecognized legacy assets schema; refusing migration")
        if _table_exists(connection, "assets_legacy_v1"):
            raise RuntimeError("Both assets and assets_legacy_v1 exist; refusing ambiguous migration")
        connection.execute("ALTER TABLE assets RENAME TO assets_legacy_v1")

    statements = [
        "CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','suspended')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE users (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT, display_name TEXT, status TEXT NOT NULL CHECK(status IN ('active','disabled')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(issuer, subject))",
        "CREATE TABLE tenant_memberships (tenant_id TEXT NOT NULL REFERENCES tenants(id), user_id TEXT NOT NULL REFERENCES users(id), status TEXT NOT NULL CHECK(status IN ('active','invited','revoked')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(tenant_id,user_id))",
        "CREATE TABLE roles (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), name TEXT NOT NULL, UNIQUE(tenant_id,name), UNIQUE(tenant_id,id))",
        "CREATE TABLE permissions (code TEXT PRIMARY KEY, description TEXT NOT NULL)",
        "CREATE TABLE role_permissions (role_id TEXT NOT NULL REFERENCES roles(id), permission_code TEXT NOT NULL REFERENCES permissions(code), PRIMARY KEY(role_id,permission_code))",
        "CREATE TABLE membership_roles (tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, role_id TEXT NOT NULL, PRIMARY KEY(tenant_id,user_id,role_id), FOREIGN KEY(tenant_id,user_id) REFERENCES tenant_memberships(tenant_id,user_id), FOREIGN KEY(tenant_id,role_id) REFERENCES roles(tenant_id,id))",
        "CREATE TABLE asset_types (code TEXT PRIMARY KEY, label TEXT NOT NULL)",
        "CREATE TABLE assets (tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT NOT NULL, legacy_id INTEGER, asset_type TEXT NOT NULL REFERENCES asset_types(code), name TEXT NOT NULL, description TEXT, lifecycle_state TEXT NOT NULL CHECK(lifecycle_state IN ('discovered','active','inactive','under_maintenance','decommissioned')), criticality TEXT NOT NULL DEFAULT 'unknown' CHECK(criticality IN ('unknown','low','medium','high','critical')), environment TEXT, owner_user_id TEXT, owner_team TEXT, source TEXT NOT NULL DEFAULT 'manual', external_key TEXT, operating_system TEXT, software_version TEXT, hostname TEXT, first_seen_at TEXT, last_seen_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, version INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,legacy_id), UNIQUE(tenant_id,source,external_key), FOREIGN KEY(tenant_id,owner_user_id) REFERENCES tenant_memberships(tenant_id,user_id))",
        "CREATE TABLE asset_identifiers (tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL, identifier_type TEXT NOT NULL CHECK(identifier_type IN ('ip','hostname','fqdn','serial_number','cloud_resource_id','package','external_id')), identifier_value TEXT NOT NULL, source TEXT NOT NULL, first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(tenant_id,asset_id,identifier_type,identifier_value), FOREIGN KEY(tenant_id,asset_id) REFERENCES assets(tenant_id,id))",
        "CREATE INDEX idx_asset_identifier_lookup ON asset_identifiers(tenant_id,identifier_type,identifier_value)",
        "CREATE TABLE asset_tags (tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL, tag TEXT NOT NULL CHECK(length(tag) BETWEEN 1 AND 64), PRIMARY KEY(tenant_id,asset_id,tag), FOREIGN KEY(tenant_id,asset_id) REFERENCES assets(tenant_id,id))",
        "CREATE TABLE asset_relationship_types (code TEXT PRIMARY KEY, inverse_code TEXT, description TEXT NOT NULL)",
        "CREATE TABLE asset_relationships (tenant_id TEXT NOT NULL, id TEXT NOT NULL, source_asset_id TEXT NOT NULL, relationship_type TEXT NOT NULL REFERENCES asset_relationship_types(code), target_asset_id TEXT NOT NULL, source TEXT NOT NULL, confidence REAL CHECK(confidence BETWEEN 0 AND 1), valid_from TEXT, valid_to TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,source_asset_id,relationship_type,target_asset_id), CHECK(source_asset_id<>target_asset_id), FOREIGN KEY(tenant_id,source_asset_id) REFERENCES assets(tenant_id,id), FOREIGN KEY(tenant_id,target_asset_id) REFERENCES assets(tenant_id,id))",
        "CREATE INDEX idx_asset_relationship_target ON asset_relationships(tenant_id,target_asset_id)",
        "CREATE TABLE audit_events (tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT NOT NULL, occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, actor_type TEXT NOT NULL, actor_id TEXT, action TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT, request_id TEXT, source_ip TEXT, outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','failure')), before_json TEXT, after_json TEXT, reason TEXT, PRIMARY KEY(tenant_id,id))",
        "CREATE INDEX idx_audit_tenant_time ON audit_events(tenant_id,occurred_at)",
        "CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'audit events are append only'); END",
        "CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'audit events are append only'); END",
    ]
    for statement in statements:
        connection.execute(statement)

    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_default','SENTINEL Default','active')")
    connection.executemany("INSERT INTO asset_types(code,label) VALUES(?,?)", _ASSET_TYPES)
    connection.executemany("INSERT INTO asset_relationship_types(code,inverse_code,description) VALUES(?,?,?)", _RELATIONSHIPS)
    connection.executemany("INSERT INTO permissions(code,description) VALUES(?,?)", [(p, p.replace(':', ' ')) for p in _PERMISSIONS])
    for role, permissions in _ROLES.items():
        role_id = f"role_default_{role}"
        connection.execute("INSERT INTO roles(id,tenant_id,name) VALUES(?,?,?)", (role_id, "tenant_default", role))
        connection.executemany("INSERT INTO role_permissions(role_id,permission_code) VALUES(?,?)", [(role_id, permission) for permission in permissions])

    if _table_exists(connection, "assets_legacy_v1"):
        old_rows = connection.execute("SELECT id,asset_name,ip_address,asset_type,operating_system,created_at FROM assets_legacy_v1 ORDER BY id").fetchall()
        for row in old_rows:
            raw_type = str(row["asset_type"]).lower()
            asset_type = raw_type if raw_type in {item[0] for item in _ASSET_TYPES} else "other"
            asset_id = f"ast_legacy_{row['id']}"
            connection.execute(
                "INSERT INTO assets(tenant_id,id,legacy_id,asset_type,name,lifecycle_state,source,operating_system,created_at,updated_at) VALUES('tenant_default',?,?,?,?,'active','legacy_import',?,?,?)",
                (asset_id, row["id"], asset_type, row["asset_name"], row["operating_system"], row["created_at"], row["created_at"]),
            )
            connection.execute(
                "INSERT INTO asset_identifiers(tenant_id,asset_id,identifier_type,identifier_value,source) VALUES('tenant_default',?,'ip',?,'legacy_import')",
                (asset_id, row["ip_address"]),
            )
            if row["asset_name"]:
                connection.execute(
                    "INSERT OR IGNORE INTO asset_identifiers(tenant_id,asset_id,identifier_type,identifier_value,source) VALUES('tenant_default',?,'hostname',?,'legacy_import')",
                    (asset_id, row["asset_name"]),
                )


def _database_dump(connection):
    return tuple(connection.iterdump())


def _verified_phase2a_backup(connection):
    """Take and verify a non-overwriting snapshot before migration 2 writes."""
    if getattr(connection, "dialect", None) == "postgresql":
        return
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError("Cannot migrate identity schema without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(source.name + ".pre_phase2a.backup")
    if not backup.exists():
        destination = sqlite3.connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
        os.chmod(backup, 0o600)
    backup_connection = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Phase 2A backup failed SQLite integrity check")
        if _database_dump(connection) != _database_dump(backup_connection):
            raise RuntimeError("Existing Phase 2A backup does not match database; refusing migration")
    finally:
        backup_connection.close()


def _migration_2(connection):
    statements = [
        """CREATE TABLE provider_connections (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
            name TEXT NOT NULL, issuer TEXT NOT NULL,
            client_id TEXT, metadata_url TEXT, jwks_url TEXT,
            status TEXT NOT NULL CHECK(status IN ('draft','pending_approval','active','suspended','retired')),
            config_version INTEGER NOT NULL DEFAULT 1 CHECK(config_version > 0),
            approved_by TEXT, approved_at TEXT,
            created_by TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, suspended_at TEXT,
            CHECK ((status IN ('draft','pending_approval') AND approved_at IS NULL)
                   OR (status IN ('active','suspended','retired')
                       AND approved_at IS NOT NULL AND approved_by IS NOT NULL)),
            FOREIGN KEY(tenant_id,approved_by) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,created_by) REFERENCES tenant_memberships(tenant_id,user_id),
            UNIQUE(tenant_id, id), UNIQUE(tenant_id, issuer)
        )""",
        "CREATE INDEX idx_provider_connections_status ON provider_connections(status)",
        """CREATE TABLE external_identities (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, provider_connection_id TEXT NOT NULL,
            subject TEXT NOT NULL, user_id TEXT NOT NULL, email_snapshot TEXT,
            email_verified INTEGER NOT NULL DEFAULT 0 CHECK(email_verified IN (0,1)),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_authenticated_at TEXT,
            linked_by TEXT,
            link_method TEXT NOT NULL CHECK(link_method IN ('migration','verified_flow','admin_recovery')),
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','unlinked','blocked')),
            unlinked_at TEXT,
            FOREIGN KEY(tenant_id,provider_connection_id) REFERENCES provider_connections(tenant_id,id),
            FOREIGN KEY(tenant_id,user_id) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,linked_by) REFERENCES tenant_memberships(tenant_id,user_id),
            UNIQUE(tenant_id,provider_connection_id,subject), UNIQUE(tenant_id,id),
            UNIQUE(tenant_id,id,user_id), UNIQUE(tenant_id,provider_connection_id,id)
        )""",
        "CREATE INDEX idx_external_identities_user ON external_identities(user_id)",
        """CREATE TABLE provider_groups (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, provider_connection_id TEXT NOT NULL,
            external_group_id TEXT NOT NULL, display_name TEXT,
            FOREIGN KEY(tenant_id,provider_connection_id) REFERENCES provider_connections(tenant_id,id),
            UNIQUE(tenant_id,provider_connection_id,external_group_id),
            UNIQUE(tenant_id,provider_connection_id,id), UNIQUE(tenant_id,id)
        )""",
        """CREATE TABLE provider_group_role_mappings (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, provider_connection_id TEXT NOT NULL,
            provider_group_id TEXT NOT NULL, role_id TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
            created_by TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(tenant_id,provider_connection_id,provider_group_id)
                REFERENCES provider_groups(tenant_id,provider_connection_id,id),
            FOREIGN KEY(tenant_id, role_id) REFERENCES roles(tenant_id, id),
            FOREIGN KEY(tenant_id,created_by) REFERENCES tenant_memberships(tenant_id,user_id),
            UNIQUE(tenant_id,provider_group_id,role_id)
        )""",
        """CREATE TABLE provider_group_sync_runs (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, provider_connection_id TEXT NOT NULL,
            started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, completed_at TEXT,
            status TEXT NOT NULL CHECK(status IN ('running','complete','failed')), error_code TEXT,
            CHECK ((status='running' AND completed_at IS NULL)
                   OR (status IN ('complete','failed') AND completed_at IS NOT NULL)),
            FOREIGN KEY(tenant_id,provider_connection_id) REFERENCES provider_connections(tenant_id,id),
            UNIQUE(tenant_id,provider_connection_id,id)
        )""",
        """CREATE TABLE provider_group_memberships (
            tenant_id TEXT NOT NULL, provider_connection_id TEXT NOT NULL,
            provider_group_id TEXT NOT NULL, external_identity_id TEXT NOT NULL,
            last_seen_sync_run_id TEXT NOT NULL,
            active INTEGER NOT NULL CHECK(active IN (0,1)),
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(provider_group_id, external_identity_id),
            FOREIGN KEY(tenant_id,provider_connection_id) REFERENCES provider_connections(tenant_id,id),
            FOREIGN KEY(tenant_id,provider_connection_id,provider_group_id) REFERENCES provider_groups(tenant_id,provider_connection_id,id),
            FOREIGN KEY(tenant_id,provider_connection_id,external_identity_id) REFERENCES external_identities(tenant_id,provider_connection_id,id),
            FOREIGN KEY(tenant_id,provider_connection_id,last_seen_sync_run_id) REFERENCES provider_group_sync_runs(tenant_id,provider_connection_id,id),
            UNIQUE(tenant_id,provider_group_id,external_identity_id),
            UNIQUE(tenant_id,provider_connection_id,provider_group_id,external_identity_id)
        )""",
        """CREATE TABLE membership_role_grants (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, role_id TEXT NOT NULL,
            source_kind TEXT NOT NULL CHECK(source_kind IN ('administrator','idp_group','migration')),
            source_key TEXT NOT NULL, external_identity_id TEXT,
            provider_connection_id TEXT, provider_group_id TEXT,
            granted_by TEXT, granted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            revoked_at TEXT, revoked_by TEXT, revoke_reason TEXT,
            FOREIGN KEY(tenant_id,user_id) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,granted_by) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,revoked_by) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,role_id) REFERENCES roles(tenant_id,id),
            FOREIGN KEY(tenant_id,external_identity_id,user_id) REFERENCES external_identities(tenant_id,id,user_id),
            FOREIGN KEY(tenant_id,provider_group_id,role_id)
                REFERENCES provider_group_role_mappings(tenant_id,provider_group_id,role_id),
            FOREIGN KEY(tenant_id,provider_group_id,external_identity_id)
                REFERENCES provider_group_memberships(tenant_id,provider_group_id,external_identity_id),
            FOREIGN KEY(tenant_id,provider_connection_id,provider_group_id,external_identity_id)
                REFERENCES provider_group_memberships(tenant_id,provider_connection_id,provider_group_id,external_identity_id),
            UNIQUE(tenant_id,user_id,role_id,source_kind,source_key),
            CHECK ((source_kind='idp_group' AND external_identity_id IS NOT NULL
                    AND provider_connection_id IS NOT NULL AND provider_group_id IS NOT NULL)
                   OR (source_kind IN ('administrator','migration') AND external_identity_id IS NULL
                       AND provider_connection_id IS NULL AND provider_group_id IS NULL)),
            CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR revoked_at IS NOT NULL)
        )""",
        "CREATE INDEX idx_membership_role_grants_active ON membership_role_grants(tenant_id,user_id,role_id) WHERE revoked_at IS NULL",
        "CREATE INDEX idx_membership_role_grants_source ON membership_role_grants(source_kind,source_key,revoked_at)",
        """CREATE TABLE auth_sessions (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
            provider_connection_id TEXT NOT NULL, external_identity_id TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, authenticated_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL, idle_expires_at TEXT NOT NULL, absolute_expires_at TEXT NOT NULL,
            revoked_at TEXT, revoke_reason TEXT, token_hash BLOB NOT NULL UNIQUE,
            csrf_token_hash BLOB NOT NULL, auth_time TEXT, amr_json TEXT,
            source_ip TEXT, user_agent_hash TEXT,
            FOREIGN KEY(tenant_id,user_id) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,provider_connection_id) REFERENCES provider_connections(tenant_id,id),
            FOREIGN KEY(tenant_id,external_identity_id,user_id) REFERENCES external_identities(tenant_id,id,user_id),
            FOREIGN KEY(tenant_id,provider_connection_id,external_identity_id)
                REFERENCES external_identities(tenant_id,provider_connection_id,id),
            UNIQUE(id,user_id), UNIQUE(id,tenant_id,user_id),
            CHECK(idle_expires_at <= absolute_expires_at)
        )""",
        "CREATE INDEX idx_auth_sessions_user_active ON auth_sessions(user_id,absolute_expires_at) WHERE revoked_at IS NULL",
        """CREATE TABLE auth_session_memberships (
            session_id TEXT NOT NULL, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
            selected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(session_id,tenant_id),
            FOREIGN KEY(session_id,tenant_id,user_id) REFERENCES auth_sessions(id,tenant_id,user_id),
            FOREIGN KEY(tenant_id,user_id) REFERENCES tenant_memberships(tenant_id,user_id)
        )""",
        """CREATE TABLE identity_audit_events (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
            occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            actor_user_id TEXT,
            provider_connection_id TEXT, external_identity_id TEXT, action TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','failure')),
            request_id TEXT, source_ip TEXT, details_json TEXT,
            FOREIGN KEY(tenant_id,actor_user_id) REFERENCES tenant_memberships(tenant_id,user_id),
            FOREIGN KEY(tenant_id,provider_connection_id) REFERENCES provider_connections(tenant_id,id),
            FOREIGN KEY(tenant_id,external_identity_id) REFERENCES external_identities(tenant_id,id),
            FOREIGN KEY(tenant_id,provider_connection_id,external_identity_id)
                REFERENCES external_identities(tenant_id,provider_connection_id,id)
        )""",
        "CREATE INDEX idx_identity_audit_tenant_time ON identity_audit_events(tenant_id,occurred_at)",
        "CREATE TRIGGER identity_audit_events_no_update BEFORE UPDATE ON identity_audit_events BEGIN SELECT RAISE(ABORT,'identity audit events are append only'); END",
        "CREATE TRIGGER identity_audit_events_no_delete BEFORE DELETE ON identity_audit_events BEGIN SELECT RAISE(ABORT,'identity audit events are append only'); END",
    ]
    for statement in statements:
        connection.execute(statement)

    connection.execute("""CREATE TABLE identity_migration_exceptions (
        user_id TEXT PRIMARY KEY REFERENCES users(id), reason TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    invalid = connection.execute(
        "SELECT u.id FROM users u JOIN tenant_memberships m ON m.user_id=u.id "
        "WHERE u.issuer IS NULL OR trim(u.issuer)='' OR u.subject IS NULL OR trim(u.subject)='' LIMIT 1"
    ).fetchone()
    if invalid:
        raise RuntimeError(f"Cannot backfill user {invalid[0]}: issuer/subject is empty")
    connections = {}
    users = connection.execute("""SELECT u.id,u.issuer,u.subject,m.tenant_id
        FROM users u JOIN tenant_memberships m ON m.user_id=u.id
        ORDER BY m.tenant_id,u.id""").fetchall()
    for row in users:
        key = (row["tenant_id"], row["issuer"])
        if key not in connections:
            digest = hashlib.sha256((row["tenant_id"] + "\\0" + row["issuer"]).encode()).hexdigest()[:32]
            pc_id = "pc_mig_" + digest
            connections[key] = pc_id
            connection.execute(
                "INSERT INTO provider_connections(id,tenant_id,name,issuer,status) VALUES(?,?,?,?,'pending_approval')",
                (pc_id, row["tenant_id"], "Migrated provider", row["issuer"]),
            )
        identity_id = "ei_mig_" + hashlib.sha256((row["tenant_id"] + "\\0" + row["issuer"] + "\\0" + row["subject"]).encode()).hexdigest()[:32]
        connection.execute(
            "INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES(?,?,?,?,?, 'migration')",
            (identity_id, row["tenant_id"], connections[key], row["subject"], row["id"]),
        )

    connection.execute("""INSERT INTO identity_migration_exceptions(user_id,reason)
        SELECT u.id,'user has no tenant membership; provider ownership cannot be inferred'
        FROM users u WHERE NOT EXISTS(SELECT 1 FROM tenant_memberships m WHERE m.user_id=u.id)""")

    for row in connection.execute(
        "SELECT tenant_id,user_id,role_id FROM membership_roles ORDER BY tenant_id,user_id,role_id"
    ).fetchall():
        key = f"legacy:{row['tenant_id']}:{row['user_id']}:{row['role_id']}"
        grant_id = "mrg_mig_" + hashlib.sha256(key.encode()).hexdigest()[:32]
        connection.execute(
            "INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key) VALUES(?,?,?,?,'migration',?)",
            (grant_id, row["tenant_id"], row["user_id"], row["role_id"], key),
        )

    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise RuntimeError("Identity migration failed foreign key validation")
    if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise RuntimeError("Identity migration failed SQLite integrity validation")
    if connection.execute(
        "SELECT COUNT(*) FROM tenant_memberships m LEFT JOIN external_identities e "
        "ON e.tenant_id=m.tenant_id AND e.user_id=m.user_id WHERE e.id IS NULL"
    ).fetchone()[0]:
        raise RuntimeError("Identity migration failed identity backfill validation")
    if connection.execute(
        "SELECT COUNT(*) FROM membership_roles m LEFT JOIN membership_role_grants g "
        "ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id AND g.role_id=m.role_id "
        "AND g.source_kind='migration' WHERE g.id IS NULL"
    ).fetchone()[0]:
        raise RuntimeError("Identity migration failed role grant backfill validation")


def _verified_v3_backup(connection):
    """Create and verify a non-overwriting snapshot immediately before v3."""
    if getattr(connection, "dialect", None) == "postgresql":
        return
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError("Cannot apply migration v3 without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(source.name + ".pre_v3.backup")
    if not backup.exists():
        destination = sqlite3.connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
        os.chmod(backup, 0o600)
    else:
        os.chmod(backup, 0o600)
    backup_connection = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Migration v3 backup failed SQLite integrity check")
        if _database_dump(connection) != _database_dump(backup_connection):
            raise RuntimeError("Existing migration v3 backup differs from database; refusing migration")
    finally:
        backup_connection.close()


def _migration_3(connection):
    # A distinct API audience cannot safely be inferred from client_id. Existing
    # providers remain pending and must be explicitly configured before activation.
    connection.execute("ALTER TABLE provider_connections ADD COLUMN audience TEXT")
    # A narrowly scoped bootstrap approval permits only the operator-selected
    # identity until a separate provider setup workflow broadens provider access.
    connection.execute("ALTER TABLE provider_connections ADD COLUMN bootstrap_subject TEXT")
    connection.execute("""CREATE TRIGGER provider_connections_require_auth_config_insert
        BEFORE INSERT ON provider_connections WHEN NEW.status='active' AND
        (trim(NEW.issuer)='' OR NEW.issuer NOT LIKE 'https://%' OR NEW.jwks_url IS NULL OR
         trim(NEW.jwks_url)='' OR NEW.jwks_url NOT LIKE 'https://%' OR
         NEW.audience IS NULL OR trim(NEW.audience)='')
        BEGIN SELECT RAISE(ABORT,'active provider requires issuer, JWKS URL and audience'); END""")
    connection.execute("""CREATE TRIGGER provider_connections_require_auth_config_activate
        BEFORE UPDATE OF status ON provider_connections WHEN NEW.status='active' AND
        (trim(NEW.issuer)='' OR NEW.issuer NOT LIKE 'https://%' OR NEW.jwks_url IS NULL OR
         trim(NEW.jwks_url)='' OR NEW.jwks_url NOT LIKE 'https://%' OR
         NEW.audience IS NULL OR trim(NEW.audience)='')
        BEGIN SELECT RAISE(ABORT,'active provider requires issuer, JWKS URL and audience'); END""")
    connection.execute("""CREATE TRIGGER provider_connections_active_config_immutable
        BEFORE UPDATE OF issuer,jwks_url,audience,bootstrap_subject ON provider_connections WHEN OLD.status='active' AND
        (NEW.issuer IS NOT OLD.issuer OR NEW.jwks_url IS NOT OLD.jwks_url OR NEW.audience IS NOT OLD.audience
         OR NEW.bootstrap_subject IS NOT OLD.bootstrap_subject)
        BEGIN SELECT RAISE(ABORT,'active provider configuration must be deactivated before changes'); END""")


def _verified_v4_backup(connection):
    """Create and verify a non-overwriting snapshot immediately before v4."""
    if getattr(connection, "dialect", None) == "postgresql":
        return
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError("Cannot apply migration v4 without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(source.name + ".pre_v4.backup")
    if not backup.exists():
        destination = sqlite3.connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
        os.chmod(backup, 0o600)
    else:
        os.chmod(backup, 0o600)
    backup_connection = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Migration v4 backup failed SQLite integrity check")
        if _database_dump(connection) != _database_dump(backup_connection):
            raise RuntimeError("Existing migration v4 backup differs from database; refusing migration")
    finally:
        backup_connection.close()


def _migration_4(connection):
    """Add the initial tenant-scoped event-ingestion tables without rewriting data."""
    statements = [
        """CREATE TABLE event_workloads (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            workload_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_instance_id TEXT NOT NULL,
            source_product TEXT NOT NULL,
            source_product_version TEXT,
            connector_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','revoked')),
            created_at TEXT NOT NULL,
            created_by TEXT NOT NULL,
            revoked_at TEXT,
            PRIMARY KEY(tenant_id,workload_id),
            UNIQUE(tenant_id,source_id,source_instance_id),
            CHECK((status='active' AND revoked_at IS NULL)
               OR (status='revoked' AND revoked_at IS NOT NULL))
        )""",
        """CREATE TABLE event_workload_keys (
            tenant_id TEXT NOT NULL,
            key_id TEXT NOT NULL,
            workload_id TEXT NOT NULL,
            public_key BLOB NOT NULL CHECK(length(public_key)=32),
            status TEXT NOT NULL CHECK(status IN ('active','revoked')),
            not_before TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            revoked_at TEXT,
            PRIMARY KEY(tenant_id,key_id),
            UNIQUE(tenant_id,workload_id,key_id),
            FOREIGN KEY(tenant_id,workload_id) REFERENCES event_workloads(tenant_id,workload_id),
            CHECK(not_before < expires_at),
            CHECK((status='active' AND revoked_at IS NULL)
               OR (status='revoked' AND revoked_at IS NOT NULL))
        )""",
        """CREATE TRIGGER event_workloads_identity_immutable
           BEFORE UPDATE OF tenant_id,workload_id,source_id,source_instance_id,source_product,source_product_version,connector_id,created_at,created_by
           ON event_workloads WHEN NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.workload_id IS NOT OLD.workload_id OR NEW.source_id IS NOT OLD.source_id
             OR NEW.source_instance_id IS NOT OLD.source_instance_id
             OR NEW.source_product IS NOT OLD.source_product
             OR NEW.source_product_version IS NOT OLD.source_product_version
             OR NEW.connector_id IS NOT OLD.connector_id OR NEW.created_at IS NOT OLD.created_at
             OR NEW.created_by IS NOT OLD.created_by
           BEGIN SELECT RAISE(ABORT,'event workload identity is immutable'); END""",
        """CREATE TRIGGER event_workload_keys_identity_immutable
           BEFORE UPDATE OF tenant_id,key_id,workload_id,public_key,not_before,expires_at,created_at
           ON event_workload_keys WHEN NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.key_id IS NOT OLD.key_id OR NEW.workload_id IS NOT OLD.workload_id
             OR NEW.public_key IS NOT OLD.public_key OR NEW.not_before IS NOT OLD.not_before
             OR NEW.expires_at IS NOT OLD.expires_at OR NEW.created_at IS NOT OLD.created_at
           BEGIN SELECT RAISE(ABORT,'event workload key identity is immutable'); END""",
        "CREATE INDEX idx_event_workload_keys_active ON event_workload_keys(tenant_id,key_id,status,expires_at)",
        """CREATE TABLE event_workload_nonces (
            tenant_id TEXT NOT NULL,
            key_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,key_id,nonce),
            FOREIGN KEY(tenant_id,key_id) REFERENCES event_workload_keys(tenant_id,key_id)
                ON DELETE CASCADE
        )""",
        "CREATE INDEX idx_event_workload_nonces_expiry ON event_workload_nonces(expires_at)",
        """CREATE TABLE raw_event_payloads (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            evidence_id TEXT NOT NULL,
            body BLOB NOT NULL,
            sha256 TEXT NOT NULL CHECK(length(sha256)=64),
            collected_at TEXT NOT NULL,
            retention_class TEXT NOT NULL,
            legal_hold INTEGER NOT NULL DEFAULT 0 CHECK(legal_hold IN (0,1)),
            PRIMARY KEY(tenant_id,evidence_id)
        )""",
        """CREATE TABLE security_events (
            tenant_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            ingestion_id TEXT NOT NULL,
            record_kind TEXT NOT NULL CHECK(record_kind IN ('raw_observation','normalized')),
            workload_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_instance_id TEXT NOT NULL,
            source_product TEXT NOT NULL,
            source_product_version TEXT,
            connector_id TEXT NOT NULL,
            source_event_id TEXT,
            idempotency_key TEXT NOT NULL,
            event_time TEXT,
            time_quality TEXT NOT NULL CHECK(time_quality IN ('source','unknown','unavailable','skewed')),
            observed_at TEXT NOT NULL,
            ingested_at TEXT NOT NULL,
            correlation_id TEXT NOT NULL,
            schema_version TEXT NOT NULL CHECK(schema_version='1.0.0'),
            normalizer_version TEXT NOT NULL,
            original_source_json TEXT NOT NULL,
            provenance_json TEXT NOT NULL,
            retention_class TEXT NOT NULL,
            payload_json TEXT,
            raw_payload_ref TEXT NOT NULL,
            content_sha256 TEXT NOT NULL CHECK(length(content_sha256)=64),
            PRIMARY KEY(tenant_id,event_id),
            UNIQUE(event_id),
            UNIQUE(tenant_id,ingestion_id,record_kind),
            UNIQUE(tenant_id,source_id,source_instance_id,idempotency_key,record_kind),
            FOREIGN KEY(tenant_id,workload_id) REFERENCES event_workloads(tenant_id,workload_id),
            FOREIGN KEY(tenant_id,raw_payload_ref) REFERENCES raw_event_payloads(tenant_id,evidence_id),
            CHECK((record_kind='raw_observation' AND payload_json IS NULL)
               OR (record_kind='normalized' AND payload_json IS NOT NULL))
        )""",
        "CREATE INDEX idx_security_events_tenant_time ON security_events(tenant_id,event_time,event_id)",
        "CREATE INDEX idx_security_events_tenant_ingested ON security_events(tenant_id,ingested_at,event_id)",
        "CREATE INDEX idx_security_events_tenant_source ON security_events(tenant_id,source_id,source_instance_id,ingested_at)",
        "CREATE TRIGGER security_events_no_update BEFORE UPDATE ON security_events BEGIN SELECT RAISE(ABORT,'security events are append only'); END",
        "CREATE TRIGGER security_events_no_delete BEFORE DELETE ON security_events BEGIN SELECT RAISE(ABORT,'security events are append only'); END",
        "CREATE TRIGGER raw_event_payloads_no_update BEFORE UPDATE ON raw_event_payloads BEGIN SELECT RAISE(ABORT,'raw event payloads are append only'); END",
        "CREATE TRIGGER raw_event_payloads_no_delete BEFORE DELETE ON raw_event_payloads BEGIN SELECT RAISE(ABORT,'raw event payloads are append only'); END",
    ]
    for statement in statements:
        connection.execute(statement)

    for permission, description in (
        ("events:read", "Read normalized tenant security events"),
        ("events:replay", "Replay normalized tenant security events"),
    ):
        connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)", (permission, description))
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'events:read' FROM roles WHERE name IN ('tenant_admin','security_analyst')"""
    )
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'events:replay' FROM roles WHERE name='tenant_admin'"""
    )
    seeded = dict(connection.execute(
        """SELECT permission_code,COUNT(*) FROM role_permissions
           WHERE permission_code IN ('events:read','events:replay')
           GROUP BY permission_code"""
    ).fetchall())
    if seeded.get("events:read", 0) < 1 or seeded.get("events:replay", 0) < 1:
        raise RuntimeError("Migration v4 failed to seed event permissions to the default roles")


def _verified_v5_backup(connection):
    """Create and verify a non-overwriting snapshot immediately before v5."""
    if getattr(connection, "dialect", None) == "postgresql":
        return
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError("Cannot apply migration v5 without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(source.name + ".pre_v5.backup")
    if not backup.exists():
        destination = sqlite3.connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
        os.chmod(backup, 0o600)
    else:
        os.chmod(backup, 0o600)
    backup_connection = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Migration v5 backup failed SQLite integrity check")
        if _database_dump(connection) != _database_dump(backup_connection):
            raise RuntimeError("Existing migration v5 backup differs from database; refusing migration")
    finally:
        backup_connection.close()


_ALERT_STATUS_VALUES = "'new','acknowledged','resolved'"


def _migration_5(connection):
    """Add the tenant-scoped detection alert tables without rewriting data."""
    statements = [
        f"""CREATE TABLE detection_alerts (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            alert_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_version INTEGER NOT NULL CHECK(rule_version >= 1),
            event_id TEXT NOT NULL,
            ingestion_id TEXT NOT NULL,
            source_event_id TEXT,
            severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
            status TEXT NOT NULL CHECK(status IN ({_ALERT_STATUS_VALUES})),
            detected_at TEXT NOT NULL,
            acknowledged_at TEXT,
            resolved_at TEXT,
            rationale_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            PRIMARY KEY(tenant_id, alert_id),
            UNIQUE(alert_id),
            UNIQUE(tenant_id, rule_id, event_id),
            FOREIGN KEY(tenant_id, event_id) REFERENCES security_events(tenant_id, event_id),
            CHECK((status='new' AND acknowledged_at IS NULL AND resolved_at IS NULL)
               OR (status='acknowledged' AND acknowledged_at IS NOT NULL AND resolved_at IS NULL)
               OR (status='resolved' AND acknowledged_at IS NOT NULL AND resolved_at IS NOT NULL))
        )""",
        "CREATE INDEX idx_detection_alerts_tenant_status ON detection_alerts(tenant_id,status,detected_at)",
        "CREATE INDEX idx_detection_alerts_tenant_rule ON detection_alerts(tenant_id,rule_id,detected_at)",
        f"""CREATE TABLE detection_alert_transitions (
            tenant_id TEXT NOT NULL,
            alert_id TEXT NOT NULL,
            transition_id TEXT NOT NULL,
            from_status TEXT CHECK(from_status IS NULL OR from_status IN ({_ALERT_STATUS_VALUES})),
            to_status TEXT NOT NULL CHECK(to_status IN ({_ALERT_STATUS_VALUES})),
            actor_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            request_id TEXT,
            source_ip TEXT,
            occurred_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id, transition_id),
            UNIQUE(transition_id),
            FOREIGN KEY(tenant_id, alert_id) REFERENCES detection_alerts(tenant_id, alert_id)
        )""",
        "CREATE INDEX idx_detection_alert_transitions_alert ON detection_alert_transitions(tenant_id,alert_id,occurred_at)",
        "CREATE TRIGGER detection_alert_transitions_no_update BEFORE UPDATE ON detection_alert_transitions BEGIN SELECT RAISE(ABORT,'detection alert transitions are append only'); END",
        "CREATE TRIGGER detection_alert_transitions_no_delete BEFORE DELETE ON detection_alert_transitions BEGIN SELECT RAISE(ABORT,'detection alert transitions are append only'); END",
    ]
    for statement in statements:
        connection.execute(statement)

    for permission, description in (
        ("alerts:read", "Read tenant detection alerts and rule catalog"),
        ("alerts:manage", "Acknowledge and resolve tenant detection alerts"),
    ):
        connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)", (permission, description))
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'alerts:read' FROM roles WHERE name IN ('tenant_admin','security_analyst')"""
    )
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'alerts:manage' FROM roles WHERE name IN ('tenant_admin','security_analyst')"""
    )
    seeded = dict(connection.execute(
        """SELECT permission_code,COUNT(*) FROM role_permissions
           WHERE permission_code IN ('alerts:read','alerts:manage')
           GROUP BY permission_code"""
    ).fetchall())
    if seeded.get("alerts:read", 0) < 1 or seeded.get("alerts:manage", 0) < 1:
        raise RuntimeError("Migration v5 failed to seed alert permissions to the default roles")


def _verified_v6_backup(connection):
    """Create and verify a non-overwriting snapshot immediately before v6."""
    if getattr(connection, "dialect", None) == "postgresql":
        return
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError("Cannot apply migration v6 without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(source.name + ".pre_v6.backup")
    if not backup.exists():
        destination = sqlite3.connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
        os.chmod(backup, 0o600)
    else:
        os.chmod(backup, 0o600)
    backup_connection = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Migration v6 backup failed SQLite integrity check")
        if _database_dump(connection) != _database_dump(backup_connection):
            raise RuntimeError("Existing migration v6 backup differs from database; refusing migration")
    finally:
        backup_connection.close()


def _migration_6(connection):
    """Add a tenant-scoped transactional handoff queue without rewriting v5 rows."""
    connection.execute(
        """CREATE TABLE event_outbox (
            tenant_id TEXT NOT NULL,
            outbox_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            schema_version TEXT NOT NULL CHECK(length(schema_version) BETWEEN 1 AND 64),
            canonical_payload_ref TEXT NOT NULL,
            canonical_event_json TEXT NOT NULL CHECK(length(canonical_event_json) <= 1048576),
            status TEXT NOT NULL CHECK(status IN ('pending','leased','completed','dead_letter')),
            created_at TEXT NOT NULL,
            available_at TEXT NOT NULL,
            retry_count INTEGER NOT NULL DEFAULT 0 CHECK(retry_count >= 0),
            retry_limit INTEGER NOT NULL DEFAULT 5 CHECK(retry_limit BETWEEN 0 AND 100),
            lease_owner TEXT CHECK(lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 128),
            lease_token TEXT CHECK(lease_token IS NULL OR length(lease_token) = 48),
            lease_expires_at TEXT,
            completed_at TEXT,
            last_error TEXT CHECK(last_error IS NULL OR length(last_error) <= 500),
            PRIMARY KEY(tenant_id,outbox_id),
            UNIQUE(tenant_id,event_id),
            FOREIGN KEY(tenant_id,event_id)
                REFERENCES security_events(tenant_id,event_id),
            CHECK(retry_count <= retry_limit),
            CHECK(canonical_payload_ref=event_id),
            CHECK((status='leased' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL
                   AND lease_expires_at IS NOT NULL)
               OR (status!='leased' AND lease_owner IS NULL AND lease_token IS NULL
                   AND lease_expires_at IS NULL)),
            CHECK((status='completed' AND completed_at IS NOT NULL)
               OR (status!='completed' AND completed_at IS NULL))
        )"""
    )
    connection.execute(
        "CREATE INDEX idx_event_outbox_ready ON event_outbox(status,available_at,created_at)"
    )
    connection.execute(
        "CREATE INDEX idx_event_outbox_event ON event_outbox(tenant_id,event_id)"
    )
    connection.execute(
        """CREATE TABLE event_outbox_history (
            tenant_id TEXT NOT NULL,
            transition_id TEXT NOT NULL,
            outbox_id TEXT NOT NULL,
            from_status TEXT CHECK(from_status IS NULL OR from_status IN
                ('pending','leased','completed','dead_letter')),
            to_status TEXT NOT NULL CHECK(to_status IN
                ('pending','leased','completed','dead_letter')),
            worker_id TEXT CHECK(worker_id IS NULL OR length(worker_id) <= 128),
            reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 128),
            occurred_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,transition_id),
            FOREIGN KEY(tenant_id,outbox_id)
                REFERENCES event_outbox(tenant_id,outbox_id)
        )"""
    )
    connection.execute(
        "CREATE INDEX idx_event_outbox_history_item ON event_outbox_history(tenant_id,outbox_id,occurred_at)"
    )
    connection.execute(
        """CREATE TRIGGER event_outbox_identity_immutable
           BEFORE UPDATE OF tenant_id,outbox_id,event_id,schema_version,
             canonical_payload_ref,canonical_event_json,created_at,retry_limit
           ON event_outbox WHEN NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.outbox_id IS NOT OLD.outbox_id OR NEW.event_id IS NOT OLD.event_id
             OR NEW.schema_version IS NOT OLD.schema_version
             OR NEW.canonical_payload_ref IS NOT OLD.canonical_payload_ref
             OR NEW.canonical_event_json IS NOT OLD.canonical_event_json
             OR NEW.created_at IS NOT OLD.created_at
             OR NEW.retry_limit IS NOT OLD.retry_limit
           BEGIN SELECT RAISE(ABORT,'event outbox identity is immutable'); END"""
    )
    connection.execute(
        """CREATE TRIGGER event_outbox_status_transition
           BEFORE UPDATE OF status ON event_outbox
           WHEN NOT ((OLD.status='pending' AND NEW.status='leased')
             OR (OLD.status='leased' AND NEW.status IN
                 ('leased','pending','completed','dead_letter')))
           BEGIN SELECT RAISE(ABORT,'invalid event outbox state transition'); END"""
    )
    connection.execute(
        "CREATE TRIGGER event_outbox_no_delete BEFORE DELETE ON event_outbox BEGIN SELECT RAISE(ABORT,'event outbox rows are retained'); END"
    )
    connection.execute(
        "CREATE TRIGGER event_outbox_history_no_update BEFORE UPDATE ON event_outbox_history BEGIN SELECT RAISE(ABORT,'event outbox history is append only'); END"
    )
    connection.execute(
        "CREATE TRIGGER event_outbox_history_no_delete BEFORE DELETE ON event_outbox_history BEGIN SELECT RAISE(ABORT,'event outbox history is append only'); END"
    )


def _migration_7(connection):
    """Add tenant-scoped Finding persistence and append-only history."""

    connection.execute(
        """CREATE TABLE findings (
            tenant_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            schema_version TEXT NOT NULL CHECK(schema_version='1.0.0'),
            finding_type TEXT NOT NULL CHECK(length(finding_type) BETWEEN 1 AND 128),
            status TEXT NOT NULL CHECK(status IN
                ('new','active','resolved','suppressed','withdrawn')),
            created_at TEXT NOT NULL,
            last_evaluated_at TEXT NOT NULL,
            producer TEXT NOT NULL,
            detector TEXT NOT NULL,
            detector_version TEXT NOT NULL,
            execution_id TEXT,
            source_json TEXT NOT NULL,
            summary TEXT NOT NULL CHECK(length(summary) BETWEEN 1 AND 2000),
            severity_json TEXT NOT NULL,
            confidence_json TEXT,
            idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 1 AND 256),
            evidence_refs_json TEXT NOT NULL,
            rationale_json TEXT NOT NULL,
            retention_json TEXT,
            PRIMARY KEY(tenant_id, finding_id),
            UNIQUE(tenant_id, producer, detector, detector_version, idempotency_key)
        )"""
    )

    connection.execute(
        """CREATE INDEX idx_findings_tenant_status
           ON findings(tenant_id, status, created_at)"""
    )

    connection.execute(
        """CREATE INDEX idx_findings_tenant_type
           ON findings(tenant_id, finding_type, created_at)"""
    )

    connection.execute(
        """CREATE TABLE finding_transitions (
            tenant_id TEXT NOT NULL,
            transition_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            from_status TEXT CHECK(from_status IS NULL OR from_status IN
                ('new','active','resolved','suppressed','withdrawn')),
            to_status TEXT NOT NULL CHECK(to_status IN
                ('new','active','resolved','suppressed','withdrawn')),
            actor_type TEXT NOT NULL CHECK(length(actor_type) BETWEEN 1 AND 64),
            actor_id TEXT NOT NULL CHECK(length(actor_id) BETWEEN 1 AND 128),
            reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 1000),
            authorization_ref TEXT,
            occurred_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id, transition_id),
            FOREIGN KEY(tenant_id, finding_id)
                REFERENCES findings(tenant_id, finding_id),
            CHECK(
                (from_status IS NULL AND to_status='new')
                OR (from_status IS NOT NULL AND from_status != to_status)
            )
        )"""
    )

    connection.execute(
        """CREATE INDEX idx_finding_transitions_item
           ON finding_transitions(tenant_id, finding_id, occurred_at)"""
    )

    connection.execute(
        """CREATE TRIGGER finding_transitions_no_update
           BEFORE UPDATE ON finding_transitions
           BEGIN SELECT RAISE(ABORT,
               'finding transitions are append only'); END"""
    )

    connection.execute(
        """CREATE TRIGGER finding_transitions_no_delete
           BEFORE DELETE ON finding_transitions
           BEGIN SELECT RAISE(ABORT,
               'finding transitions are append only'); END"""
    )

    connection.execute(
        """CREATE TRIGGER finding_identity_immutable
           BEFORE UPDATE OF tenant_id, finding_id, schema_version,
             finding_type, created_at, producer, detector,
             detector_version, execution_id, source_json, summary,
             severity_json, confidence_json, idempotency_key,
             evidence_refs_json, rationale_json, retention_json
           ON findings
           BEGIN SELECT RAISE(ABORT,
               'finding assertion identity is immutable'); END"""
    )



def _migration_8(connection):
    """Link tenant-scoped findings to operational detection alerts."""
    connection.execute(
        """CREATE TABLE detection_alert_findings (
            tenant_id TEXT NOT NULL,
            alert_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            relation_role TEXT NOT NULL DEFAULT 'primary'
                CHECK(relation_role IN ('primary','supporting','related')),
            linked_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id, alert_id, finding_id),
            FOREIGN KEY(tenant_id, alert_id)
                REFERENCES detection_alerts(tenant_id, alert_id),
            FOREIGN KEY(tenant_id, finding_id)
                REFERENCES findings(tenant_id, finding_id)
        )"""
    )
    connection.execute(
        """CREATE INDEX idx_detection_alert_findings_finding
           ON detection_alert_findings(tenant_id, finding_id, linked_at)"""
    )
    connection.execute(
        "CREATE TRIGGER detection_alert_findings_no_update BEFORE UPDATE ON detection_alert_findings "
        "BEGIN SELECT RAISE(ABORT,'alert finding links are immutable'); END"
    )
    connection.execute(
        "CREATE TRIGGER detection_alert_findings_no_delete BEFORE DELETE ON detection_alert_findings "
        "BEGIN SELECT RAISE(ABORT,'alert finding links are retained'); END"
    )

    for permission, description in (
        ("findings:read", "Read tenant findings and transition history"),
        ("findings:manage", "Transition tenant finding lifecycle"),
    ):
        connection.execute(
            "INSERT OR IGNORE INTO permissions(code,description) VALUES(?,?)",
            (permission, description),
        )
        connection.execute(
            """INSERT OR IGNORE INTO role_permissions(role_id,permission_code)
               SELECT id,? FROM roles WHERE name IN ('tenant_admin','security_analyst')""",
            (permission,),
        )


def _migration_9(connection):
    """Require state changes to carry matching transition and audit records."""
    connection.execute("ALTER TABLE findings ADD COLUMN status_changed_at TEXT")
    connection.execute(
        """UPDATE findings SET status_changed_at=COALESCE(
             (SELECT occurred_at FROM finding_transitions t
              WHERE t.tenant_id=findings.tenant_id AND t.finding_id=findings.finding_id
              ORDER BY occurred_at DESC,transition_id DESC LIMIT 1), created_at)"""
    )

    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute(
            """CREATE OR REPLACE FUNCTION finding_status_guard_fn()
               RETURNS trigger LANGUAGE plpgsql AS $sentinel$
               DECLARE matching_record BOOLEAN;
               BEGIN
                 IF NEW.status IS NOT DISTINCT FROM OLD.status
                    AND NEW.status_changed_at IS NOT DISTINCT FROM OLD.status_changed_at THEN
                   RETURN NEW;
                 END IF;
                 IF NOT ((OLD.status='new' AND NEW.status IN
                              ('active','resolved','suppressed','withdrawn'))
                      OR (OLD.status='active' AND NEW.status IN
                              ('resolved','suppressed','withdrawn'))
                      OR (OLD.status='resolved' AND NEW.status='active')) THEN
                   RAISE EXCEPTION USING ERRCODE='23514',
                     MESSAGE='finding status change requires an authorized transition';
                 END IF;
                 SELECT EXISTS (
                   SELECT 1 FROM finding_transitions t
                   JOIN audit_events a ON a.tenant_id=t.tenant_id
                     AND a.resource_type='finding' AND a.resource_id=t.finding_id
                     AND a.actor_type=t.actor_type AND a.actor_id=t.actor_id
                     AND a.request_id IS NOT DISTINCT FROM t.authorization_ref
                     AND a.reason='transition_' || t.from_status || '_to_' || t.to_status
                                  || ': ' || t.reason
                   WHERE t.tenant_id=OLD.tenant_id AND t.finding_id=OLD.finding_id
                     AND t.from_status=OLD.status AND t.to_status=NEW.status
                     AND t.actor_type='user' AND t.occurred_at=NEW.status_changed_at
                     AND EXISTS (
                       SELECT 1 FROM tenant_memberships m
                       JOIN membership_roles mr ON mr.tenant_id=m.tenant_id
                         AND mr.user_id=m.user_id
                       JOIN role_permissions rp ON rp.role_id=mr.role_id
                       WHERE m.tenant_id=t.tenant_id AND m.user_id=t.actor_id
                         AND m.status='active' AND rp.permission_code='findings:manage'
                     )
                     AND a.action=CASE WHEN OLD.status='resolved' AND NEW.status='active'
                                       THEN 'finding.reopened' ELSE 'finding.transitioned' END
                 ) INTO matching_record;
                 IF NOT matching_record THEN
                   RAISE EXCEPTION USING ERRCODE='23514',
                     MESSAGE='finding status change requires matching transition and audit records';
                 END IF;
                 RETURN NEW;
               END;
               $sentinel$"""
        )
        connection.execute(
            """CREATE TRIGGER finding_status_guard BEFORE UPDATE OF status,status_changed_at
               ON findings FOR EACH ROW EXECUTE FUNCTION finding_status_guard_fn()"""
        )
    else:
        connection.execute(
            """CREATE TRIGGER finding_status_guard
               BEFORE UPDATE OF status,status_changed_at ON findings
               WHEN NEW.status IS NOT OLD.status
                 OR NEW.status_changed_at IS NOT OLD.status_changed_at
               BEGIN
                 SELECT CASE WHEN NOT (
                   (OLD.status='new' AND NEW.status IN
                     ('active','resolved','suppressed','withdrawn'))
                   OR (OLD.status='active' AND NEW.status IN
                     ('resolved','suppressed','withdrawn'))
                   OR (OLD.status='resolved' AND NEW.status='active')
                 ) THEN RAISE(ABORT,
                   'finding status change requires an authorized transition') END;
                 SELECT CASE WHEN NOT EXISTS (
                   SELECT 1 FROM finding_transitions t
                   JOIN audit_events a ON a.tenant_id=t.tenant_id
                     AND a.resource_type='finding' AND a.resource_id=t.finding_id
                     AND a.actor_type=t.actor_type AND a.actor_id=t.actor_id
                     AND a.request_id IS t.authorization_ref
                     AND a.reason='transition_' || t.from_status || '_to_' || t.to_status
                                  || ': ' || t.reason
                   WHERE t.tenant_id=OLD.tenant_id AND t.finding_id=OLD.finding_id
                     AND t.from_status=OLD.status AND t.to_status=NEW.status
                     AND t.actor_type='user' AND t.occurred_at=NEW.status_changed_at
                     AND EXISTS (
                       SELECT 1 FROM tenant_memberships m
                       JOIN membership_roles mr ON mr.tenant_id=m.tenant_id
                         AND mr.user_id=m.user_id
                       JOIN role_permissions rp ON rp.role_id=mr.role_id
                       WHERE m.tenant_id=t.tenant_id AND m.user_id=t.actor_id
                         AND m.status='active' AND rp.permission_code='findings:manage'
                     )
                     AND a.action=CASE WHEN OLD.status='resolved' AND NEW.status='active'
                                       THEN 'finding.reopened' ELSE 'finding.transitioned' END
                 ) THEN RAISE(ABORT,
                   'finding status change requires matching transition and audit records') END;
               END"""
        )


def _migration_10(connection):
    """Use active role grants as the finding-status authorization source."""
    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute("DROP TRIGGER IF EXISTS finding_status_guard ON findings")
        connection.execute(
            """CREATE OR REPLACE FUNCTION finding_status_guard_fn()
               RETURNS trigger LANGUAGE plpgsql AS $sentinel$
               DECLARE matching_record BOOLEAN;
               BEGIN
                 IF NEW.status IS NOT DISTINCT FROM OLD.status
                    AND NEW.status_changed_at IS NOT DISTINCT FROM OLD.status_changed_at THEN
                   RETURN NEW;
                 END IF;
                 IF NOT ((OLD.status='new' AND NEW.status IN
                              ('active','resolved','suppressed','withdrawn'))
                      OR (OLD.status='active' AND NEW.status IN
                              ('resolved','suppressed','withdrawn'))
                      OR (OLD.status='resolved' AND NEW.status='active')) THEN
                   RAISE EXCEPTION USING ERRCODE='23514',
                     MESSAGE='finding status change requires an authorized transition';
                 END IF;
                 SELECT EXISTS (
                   SELECT 1 FROM finding_transitions t
                   JOIN audit_events a ON a.tenant_id=t.tenant_id
                     AND a.resource_type='finding' AND a.resource_id=t.finding_id
                     AND a.actor_type=t.actor_type AND a.actor_id=t.actor_id
                     AND a.request_id IS NOT DISTINCT FROM t.authorization_ref
                     AND a.reason='transition_' || t.from_status || '_to_' || t.to_status
                                  || ': ' || t.reason
                   WHERE t.tenant_id=OLD.tenant_id AND t.finding_id=OLD.finding_id
                     AND t.from_status=OLD.status AND t.to_status=NEW.status
                     AND t.actor_type='user' AND t.occurred_at=NEW.status_changed_at
                     AND EXISTS (
                       SELECT 1 FROM tenant_memberships m
                       JOIN membership_role_grants g ON g.tenant_id=m.tenant_id
                         AND g.user_id=m.user_id AND g.revoked_at IS NULL
                       JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                       JOIN role_permissions rp ON rp.role_id=r.id
                       WHERE m.tenant_id=t.tenant_id AND m.user_id=t.actor_id
                         AND m.status='active' AND rp.permission_code='findings:manage'
                     )
                     AND a.action=CASE WHEN OLD.status='resolved' AND NEW.status='active'
                                       THEN 'finding.reopened' ELSE 'finding.transitioned' END
                 ) INTO matching_record;
                 IF NOT matching_record THEN
                   RAISE EXCEPTION USING ERRCODE='23514',
                     MESSAGE='finding status change requires matching transition and audit records';
                 END IF;
                 RETURN NEW;
               END;
               $sentinel$"""
        )
        connection.execute(
            """CREATE TRIGGER finding_status_guard BEFORE UPDATE OF status,status_changed_at
               ON findings FOR EACH ROW EXECUTE FUNCTION finding_status_guard_fn()"""
        )
    else:
        connection.execute("DROP TRIGGER IF EXISTS finding_status_guard")
        connection.execute(
            """CREATE TRIGGER finding_status_guard
               BEFORE UPDATE OF status,status_changed_at ON findings
               WHEN NEW.status IS NOT OLD.status
                 OR NEW.status_changed_at IS NOT OLD.status_changed_at
               BEGIN
                 SELECT CASE WHEN NOT (
                   (OLD.status='new' AND NEW.status IN
                     ('active','resolved','suppressed','withdrawn'))
                   OR (OLD.status='active' AND NEW.status IN
                     ('resolved','suppressed','withdrawn'))
                   OR (OLD.status='resolved' AND NEW.status='active')
                 ) THEN RAISE(ABORT,
                   'finding status change requires an authorized transition') END;
                 SELECT CASE WHEN NOT EXISTS (
                   SELECT 1 FROM finding_transitions t
                   JOIN audit_events a ON a.tenant_id=t.tenant_id
                     AND a.resource_type='finding' AND a.resource_id=t.finding_id
                     AND a.actor_type=t.actor_type AND a.actor_id=t.actor_id
                     AND a.request_id IS t.authorization_ref
                     AND a.reason='transition_' || t.from_status || '_to_' || t.to_status
                                  || ': ' || t.reason
                   WHERE t.tenant_id=OLD.tenant_id AND t.finding_id=OLD.finding_id
                     AND t.from_status=OLD.status AND t.to_status=NEW.status
                     AND t.actor_type='user' AND t.occurred_at=NEW.status_changed_at
                     AND EXISTS (
                       SELECT 1 FROM tenant_memberships m
                       JOIN membership_role_grants g ON g.tenant_id=m.tenant_id
                         AND g.user_id=m.user_id AND g.revoked_at IS NULL
                       JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                       JOIN role_permissions rp ON rp.role_id=r.id
                       WHERE m.tenant_id=t.tenant_id AND m.user_id=t.actor_id
                         AND m.status='active' AND rp.permission_code='findings:manage'
                     )
                     AND a.action=CASE WHEN OLD.status='resolved' AND NEW.status='active'
                                       THEN 'finding.reopened' ELSE 'finding.transitioned' END
                 ) THEN RAISE(ABORT,
                   'finding status change requires matching transition and audit records') END;
               END"""
        )


_RLS_TENANT_TABLES = (
    "tenants", "users", "tenant_memberships", "roles", "role_permissions",
    "membership_roles", "membership_role_grants", "provider_connections",
    "external_identities", "identity_audit_events", "assets",
    "asset_identifiers", "asset_tags", "asset_relationships", "audit_events",
    "event_workloads", "event_workload_keys", "event_workload_nonces",
    "raw_event_payloads", "security_events", "event_outbox",
    "event_outbox_history", "detection_alerts", "detection_alert_transitions",
    "findings", "finding_transitions", "detection_alert_findings",
    "retention_policies", "retention_actions", "correlation_rules",
    "correlation_rule_versions", "correlation_groups",
    "correlation_group_members", "correlation_group_transitions",
    "correlation_outbox", "correlation_outbox_history",
)


def _migration_11(connection):
    """Enable tenant isolation for PostgreSQL; SQLite remains application-scoped."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    tenant_tables = set()
    rows = connection.execute(
        """SELECT table_name FROM information_schema.columns
           WHERE table_schema=current_schema() AND column_name='tenant_id'"""
    ).fetchall()
    tenant_tables.update(row[0] for row in rows)
    if _table_exists(connection, "tenants"):
        tenant_tables.add("tenants")
    for table in sorted(tenant_tables):
        connection.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        connection.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        tenant_column = "id" if table == "tenants" else "tenant_id"
        connection.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table}"')
        connection.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" '
            f"USING ({tenant_column} = NULLIF(current_setting('app.current_tenant', true), '')) "
            f"WITH CHECK ({tenant_column} = NULLIF(current_setting('app.current_tenant', true), ''))"
        )
    connection.execute(
        """DO $sentinel$
           DECLARE delete_table text;
           BEGIN
             IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sentinel_app') THEN
               EXECUTE format('GRANT USAGE ON SCHEMA %I TO sentinel_app', current_schema());
               EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA %I TO sentinel_app',
                              current_schema());
               FOR delete_table IN
                 SELECT unnest(ARRAY[
                   'asset_identifiers','asset_tags','security_events',
                   'raw_event_payloads','event_workload_nonces'])
               LOOP
                 IF EXISTS (
                   SELECT 1 FROM pg_tables
                   WHERE schemaname=current_schema() AND tablename=delete_table
                 ) THEN
                   EXECUTE format('GRANT DELETE ON TABLE %I.%I TO sentinel_app',
                                  current_schema(), delete_table);
                 END IF;
               END LOOP;
               EXECUTE format(
                 'ALTER DEFAULT PRIVILEGES FOR ROLE sentinel_owner IN SCHEMA %I '
                 'GRANT SELECT, INSERT, UPDATE ON TABLES TO sentinel_app',
                 current_schema()
               );
             END IF;
           END;
           $sentinel$"""
    )


def _verified_retention_or_correlation_backup(connection, version):
    """Verify a private, non-overwriting SQLite snapshot before upgrading."""
    source_value = connection.execute("PRAGMA database_list").fetchone()[2]
    if not source_value:
        raise RuntimeError(f"Cannot apply migration v{version} without a file-backed backup")
    source = Path(source_value)
    backup = source.with_name(f"{source.name}.pre_v{version}.backup")
    try:
        descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(descriptor)
        destination = sqlite3.connect(backup)
        try:
            connection.backup(destination)
            destination.commit()
        finally:
            destination.close()
    os.chmod(backup, 0o600)
    backup_connection = sqlite3.connect(f"{backup.resolve().as_uri()}?mode=ro", uri=True)
    try:
        if backup_connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError(f"Migration v{version} backup failed SQLite integrity check")
        if _database_dump(connection) != _database_dump(backup_connection):
            raise RuntimeError(
                f"Existing migration v{version} backup differs from database; refusing migration"
            )
    finally:
        backup_connection.close()


def _migration_12(connection):
    """Add tenant retention configuration and legal-hold lifecycle support."""
    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute(
            "ALTER TABLE raw_event_payloads "
            "ADD COLUMN IF NOT EXISTS legal_hold BOOLEAN NOT NULL DEFAULT FALSE"
        )
    else:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(raw_event_payloads)")}
        if "legal_hold" not in columns:
            connection.execute(
                  "ALTER TABLE raw_event_payloads ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0 "
                  "CHECK(legal_hold IN (0,1))"
            )

    connection.execute(
        """CREATE TABLE retention_policies (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            policy_id TEXT NOT NULL,
            retention_class TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            ttl_days INTEGER NOT NULL CHECK(ttl_days > 0),
            legal_hold_required INTEGER NOT NULL DEFAULT 0 CHECK(legal_hold_required IN (0,1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,retention_class),
            UNIQUE(tenant_id,policy_id)
        )"""
    )
    connection.execute(
        "CREATE INDEX idx_retention_policies_tenant "
        "ON retention_policies(tenant_id)"
    )
    connection.execute(
        """CREATE TABLE retention_actions (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            action_id TEXT NOT NULL,
            retention_class TEXT,
            evidence_id TEXT,
            action TEXT NOT NULL,
            actor_type TEXT NOT NULL,
            actor_id TEXT,
            reason TEXT,
            occurred_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,action_id)
        )"""
    )
    connection.execute(
        "CREATE INDEX idx_retention_actions_tenant_time "
        "ON retention_actions(tenant_id,occurred_at)"
    )
    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute(
            """CREATE OR REPLACE FUNCTION sentinel_reject_mutation()
               RETURNS trigger LANGUAGE plpgsql AS $sentinel$
               BEGIN RAISE EXCEPTION 'retention actions are append only'; END;
               $sentinel$"""
        )
        connection.execute(
            "CREATE TRIGGER retention_actions_no_update BEFORE UPDATE ON retention_actions "
            "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_mutation()"
        )
        connection.execute(
            "CREATE TRIGGER retention_actions_no_delete BEFORE DELETE ON retention_actions "
            "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_mutation()"
        )
    else:
        connection.execute(
            "CREATE TRIGGER retention_actions_no_update "
            "BEFORE UPDATE ON retention_actions "
            "BEGIN SELECT RAISE(ABORT,'retention actions are append only'); END"
        )
        connection.execute(
            "CREATE TRIGGER retention_actions_no_delete "
            "BEFORE DELETE ON retention_actions "
            "BEGIN SELECT RAISE(ABORT,'retention actions are append only'); END"
        )


def _migration_13(connection):
    """Add tenant-scoped correlation rules, groups, and delivery outbox."""
    statements = (
        """CREATE TABLE correlation_rules (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            rule_id TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,rule_id)
        )""",
        """CREATE TABLE correlation_rule_versions (
            tenant_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            version INTEGER NOT NULL CHECK(version > 0),
            status TEXT NOT NULL CHECK(status IN ('draft','published','superseded')),
            configuration_json TEXT NOT NULL,
            correlation_type TEXT NOT NULL,
            grouping_mode TEXT NOT NULL,
            severity TEXT NOT NULL,
            created_at TEXT NOT NULL,
            published_at TEXT,
            created_by TEXT NOT NULL,
            PRIMARY KEY(tenant_id,rule_id,version),
            FOREIGN KEY(tenant_id,rule_id) REFERENCES correlation_rules(tenant_id,rule_id)
        )""",
        "CREATE INDEX idx_correlation_rule_versions_status "
        "ON correlation_rule_versions(tenant_id,rule_id,status)",
        """CREATE TABLE correlation_groups (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            group_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_version INTEGER NOT NULL,
            grouping_mode TEXT NOT NULL,
            grouping_key TEXT NOT NULL,
            time_window_identity TEXT NOT NULL,
            window_start INTEGER,
            window_end INTEGER,
            member_count INTEGER NOT NULL DEFAULT 0 CHECK(member_count >= 0),
            status TEXT NOT NULL CHECK(status IN ('open','closed')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            closed_at TEXT,
            PRIMARY KEY(tenant_id,group_id),
            UNIQUE(tenant_id,rule_id,rule_version,grouping_mode,grouping_key,time_window_identity),
            FOREIGN KEY(tenant_id,rule_id,rule_version)
                  REFERENCES correlation_rule_versions(tenant_id,rule_id,version)
        )""",
        """CREATE TABLE correlation_group_members (
            tenant_id TEXT NOT NULL,
            group_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            ingested_at TEXT NOT NULL,
            correlated_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,group_id,event_id),
            FOREIGN KEY(tenant_id,group_id) REFERENCES correlation_groups(tenant_id,group_id)
        )""",
        "CREATE INDEX idx_correlation_group_members_event "
        "ON correlation_group_members(tenant_id,event_id)",
        """CREATE TABLE correlation_group_transitions (
            tenant_id TEXT NOT NULL,
            transition_id TEXT NOT NULL,
            group_id TEXT NOT NULL,
            from_status TEXT,
            to_status TEXT NOT NULL,
            actor_type TEXT NOT NULL,
            actor_id TEXT,
            reason TEXT,
            occurred_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,transition_id),
            FOREIGN KEY(tenant_id,group_id) REFERENCES correlation_groups(tenant_id,group_id)
        )""",
        """CREATE TABLE correlation_outbox (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            outbox_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            canonical_event_json TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','leased','completed','dead_letter')),
            created_at TEXT NOT NULL,
            available_at TEXT NOT NULL,
            retry_count INTEGER NOT NULL DEFAULT 0,
            retry_limit INTEGER NOT NULL DEFAULT 5,
            lease_owner TEXT,
            lease_token TEXT,
            lease_expires_at TEXT,
            completed_at TEXT,
            last_error TEXT,
            PRIMARY KEY(tenant_id,outbox_id),
            UNIQUE(tenant_id,event_id)
        )""",
        "CREATE INDEX idx_correlation_outbox_claim "
        "ON correlation_outbox(status,available_at)",
        """CREATE TABLE correlation_outbox_history (
            tenant_id TEXT NOT NULL,
            transition_id TEXT NOT NULL,
            outbox_id TEXT NOT NULL,
            from_status TEXT,
            to_status TEXT NOT NULL,
            worker_id TEXT,
            reason TEXT,
            occurred_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id,transition_id),
            FOREIGN KEY(tenant_id,outbox_id) REFERENCES correlation_outbox(tenant_id,outbox_id)
        )""",
    )
    for statement in statements:
        connection.execute(statement)

    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute(
            "INSERT INTO permissions(code,description) VALUES"
            "('correlation:read','Correlation read'),"
            "('correlation:manage','Correlation manage') "
            "ON CONFLICT(code) DO NOTHING"
        )
        for permission, role_name in (
            ("correlation:read", "tenant_admin"),
            ("correlation:manage", "tenant_admin"),
            ("correlation:read", "security_analyst"),
        ):
            connection.execute(
                """INSERT INTO role_permissions(role_id,permission_code)
                   SELECT r.id,%s FROM roles r
                   WHERE r.name=%s
                   ON CONFLICT(role_id,permission_code) DO NOTHING""",
                (permission, role_name),
            )
    else:
        connection.execute(
            "INSERT OR IGNORE INTO permissions(code,description) "
            "VALUES('correlation:read','Correlation read'),"
            "('correlation:manage','Correlation manage')"
        )
        for permission, role_name in (
            ("correlation:read", "tenant_admin"),
            ("correlation:manage", "tenant_admin"),
            ("correlation:read", "security_analyst"),
        ):
            connection.execute(
                "INSERT OR IGNORE INTO role_permissions(role_id,permission_code) "
                "SELECT r.id,? FROM roles r WHERE r.name=?",
                (permission, role_name),
            )

    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute(
            """CREATE OR REPLACE FUNCTION sentinel_reject_correlation_mutation()
               RETURNS trigger LANGUAGE plpgsql AS $sentinel$
               BEGIN RAISE EXCEPTION 'correlation history is append only'; END;
               $sentinel$"""
        )
        for table in ("correlation_group_transitions", "correlation_outbox_history"):
            connection.execute(
                f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} "
                "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_correlation_mutation()"
            )
            connection.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
                "FOR EACH ROW EXECUTE FUNCTION sentinel_reject_correlation_mutation()"
            )
    else:
        connection.execute(
            "CREATE TRIGGER correlation_group_transitions_no_update "
            "BEFORE UPDATE ON correlation_group_transitions "
            "BEGIN SELECT RAISE(ABORT,'correlation group transitions are append only'); END"
        )
        connection.execute(
            "CREATE TRIGGER correlation_group_transitions_no_delete "
            "BEFORE DELETE ON correlation_group_transitions "
            "BEGIN SELECT RAISE(ABORT,'correlation group transitions are append only'); END"
        )
        connection.execute(
            "CREATE TRIGGER correlation_outbox_history_no_update "
            "BEFORE UPDATE ON correlation_outbox_history "
            "BEGIN SELECT RAISE(ABORT,'correlation outbox history is append only'); END"
        )
        connection.execute(
            "CREATE TRIGGER correlation_outbox_history_no_delete "
            "BEFORE DELETE ON correlation_outbox_history "
            "BEGIN SELECT RAISE(ABORT,'correlation outbox history is append only'); END"
        )


def _pg_quote_identifier(identifier):
    if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", identifier):
        raise ValueError("Unsafe PostgreSQL identifier")
    return '"' + identifier + '"'


def _postgres_tenant_tables(connection):
    """Discover tenant-owned tables from the live application schema."""
    rows = connection.execute(
        """SELECT c.table_name
           FROM information_schema.columns c
           JOIN pg_class pc ON pc.relname=c.table_name
           JOIN pg_namespace pn ON pn.oid=pc.relnamespace
           WHERE c.table_schema=current_schema()
             AND pn.nspname=current_schema()
             AND c.column_name='tenant_id'
           GROUP BY c.table_name
           ORDER BY c.table_name"""
    ).fetchall()
    tables = {row[0] for row in rows}
    if _table_exists(connection, "tenants"):
        tables.add("tenants")
    tables.difference_update({
        "tenant_context_keys",
        "tenant_context_sessions",
        "tenant_context_used_assertions",
    })
    return sorted(tables)


def tenant_rls_audit(connection):
    """Return tenant-RLS defects for the current PostgreSQL application schema."""
    if getattr(connection, "dialect", None) != "postgresql":
        return []
    tenant_tables = set(_postgres_tenant_tables(connection))
    issues = []
    for table in tenant_tables:
        table_row = connection.execute(
            """SELECT relrowsecurity,relforcerowsecurity
               FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname=current_schema() AND c.relname=?""",
            (table,),
        ).fetchone()
        if table_row is None:
            issues.append({"table": table, "issue": "tenant_table_missing"})
            continue
        if not bool(table_row[0]):
            issues.append({"table": table, "issue": "rls_disabled"})
        if not bool(table_row[1]):
            issues.append({"table": table, "issue": "rls_not_forced"})
        policies = connection.execute(
            """SELECT polname,pg_get_expr(polqual,polrelid),
                      pg_get_expr(polwithcheck,polrelid)
               FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid
               JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname=current_schema() AND c.relname=?""",
            (table,),
        ).fetchall()
        policy = next((row for row in policies if row[0] == "tenant_isolation"), None)
        if policy is None:
            issues.append({"table": table, "issue": "tenant_isolation_policy_missing"})
            continue
        key = "id" if table == "tenants" else "tenant_id"
        expressions = " ".join(str(value or "") for value in (policy[1], policy[2]))
        if key not in expressions or not (
            "sentinel_current_tenant_context" in expressions
            or "app.current_tenant" in expressions
        ):
            issues.append({"table": table, "issue": "tenant_isolation_policy_invalid"})
    return issues


def _migration_14(connection):
    """Reconcile RLS protection for every tenant table in the live schema."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    for table in _postgres_tenant_tables(connection):
        quoted_table = _pg_quote_identifier(table)
        tenant_column = "id" if table == "tenants" else "tenant_id"
        connection.execute(f"ALTER TABLE {quoted_table} ENABLE ROW LEVEL SECURITY")
        connection.execute(f"ALTER TABLE {quoted_table} FORCE ROW LEVEL SECURITY")
        connection.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {quoted_table}")
        connection.execute(
            f"CREATE POLICY tenant_isolation ON {quoted_table} "
            f"FOR ALL "
            f"USING ({_pg_quote_identifier(tenant_column)} = "
            "NULLIF(current_setting('app.current_tenant', true), '')) "
            f"WITH CHECK ({_pg_quote_identifier(tenant_column)} = "
            "NULLIF(current_setting('app.current_tenant', true), ''))"
        )
    issues = tenant_rls_audit(connection)
    if issues:
        raise RuntimeError("Tenant RLS audit failed: " + repr(issues))


def _migration_15(connection):
    """Install database-verifiable tenant context assertions and session RLS."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema_name = connection.execute("SELECT current_schema()").fetchone()[0]
    schema_sql = _pg_quote_identifier(schema_name)
    connection.execute(
        "CREATE EXTENSION IF NOT EXISTS pgcrypto"
    )
    connection.execute(
        """CREATE TABLE tenant_context_keys (
            key_id TEXT PRIMARY KEY,
            secret_hex TEXT NOT NULL,
            active BOOLEAN NOT NULL DEFAULT TRUE,
            not_before TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            expires_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
        )"""
    )
    connection.execute(
        """CREATE TABLE tenant_context_sessions (
            backend_pid BIGINT PRIMARY KEY,
            principal_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            key_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
        )"""
    )
    connection.execute(
        """CREATE TABLE tenant_context_used_assertions (
            principal_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            key_id TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            used_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY(principal_id,nonce)
        )"""
    )
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_current_tenant_context()
           RETURNS text LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           DECLARE tenant text;
           BEGIN
             SELECT s.tenant_id INTO tenant
             FROM tenant_context_sessions s
             WHERE s.backend_pid=pg_backend_pid()
               AND s.expires_at>clock_timestamp();
             IF tenant IS NULL THEN
               DELETE FROM tenant_context_sessions
               WHERE backend_pid=pg_backend_pid();
               RETURN NULL;
             END IF;
             RETURN tenant;
           END;
           $sentinel$"""
    )
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_clear_tenant_context()
           RETURNS void LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           BEGIN
             DELETE FROM tenant_context_sessions
             WHERE backend_pid=pg_backend_pid();
           END;
           $sentinel$"""
    )
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_set_tenant_context(
             p_principal_id text,p_tenant_id text,p_expires_at bigint,
             p_nonce text,p_signature text,p_key_id text)
           RETURNS text LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           DECLARE
             key_row tenant_context_keys%ROWTYPE;
             expected_signature text;
             payload text;
             now_unix bigint;
             reused_session boolean;
           BEGIN
             IF p_principal_id IS NULL OR length(p_principal_id) NOT BETWEEN 1 AND 500
                OR p_tenant_id IS NULL OR length(p_tenant_id) NOT BETWEEN 1 AND 200
                OR p_nonce IS NULL OR length(p_nonce) NOT BETWEEN 16 AND 128
                OR p_signature IS NULL OR length(p_signature)!=64
                OR p_key_id IS NULL OR length(p_key_id)>128
                OR p_expires_at IS NULL THEN
               RAISE EXCEPTION USING ERRCODE='22023',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             now_unix=EXTRACT(EPOCH FROM clock_timestamp())::bigint;
             IF p_expires_at <= now_unix OR p_expires_at > now_unix+900 THEN
               RAISE EXCEPTION USING ERRCODE='22023',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             SELECT k.* INTO key_row
             FROM tenant_context_keys k
             WHERE k.key_id=p_key_id AND k.active=TRUE
               AND k.not_before<=clock_timestamp()
               AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp());
             IF NOT FOUND THEN
               RAISE EXCEPTION USING ERRCODE='28000',
                 MESSAGE='invalid tenant context key';
             END IF;
             payload='SENTINEL-TENANT-ASSERTION-V1'||chr(10)
                     ||p_principal_id||chr(10)||p_tenant_id||chr(10)
                     ||p_expires_at::text||chr(10)||p_nonce;
             expected_signature=encode(
               hmac(convert_to(payload,'UTF8'),decode(key_row.secret_hex,'hex'),'sha256'),
               'hex');
             IF expected_signature IS DISTINCT FROM lower(p_signature) THEN
               RAISE EXCEPTION USING ERRCODE='28000',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
             INSERT INTO tenant_context_sessions(
               backend_pid,principal_id,tenant_id,key_id,nonce,expires_at
             ) VALUES(
               pg_backend_pid(),p_principal_id,p_tenant_id,p_key_id,p_nonce,
               to_timestamp(p_expires_at)
             );
             IF NOT EXISTS (
               SELECT 1 FROM users u
               JOIN tenant_memberships m ON m.user_id=u.id
               JOIN tenants t ON t.id=m.tenant_id
               WHERE u.id=p_principal_id AND u.status='active'
                 AND m.tenant_id=p_tenant_id AND m.status='active'
                 AND t.status='active'
             ) THEN
               DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
               RAISE EXCEPTION USING ERRCODE='42501',
                 MESSAGE='unauthorized tenant context';
             END IF;
             INSERT INTO tenant_context_used_assertions(
               principal_id,nonce,tenant_id,key_id,expires_at
             ) VALUES(
               p_principal_id,p_nonce,p_tenant_id,p_key_id,
               to_timestamp(p_expires_at)
             );
             DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
             INSERT INTO tenant_context_sessions(
               backend_pid,principal_id,tenant_id,key_id,nonce,expires_at
             ) VALUES(
               pg_backend_pid(),p_principal_id,p_tenant_id,p_key_id,
               p_nonce,to_timestamp(p_expires_at)
             );
             RETURN p_tenant_id;
           END;
           $sentinel$"""
    )
    connection.execute(
        "REVOKE ALL ON TABLE tenant_context_keys FROM PUBLIC"
    )
    connection.execute(
        "REVOKE ALL ON TABLE tenant_context_sessions FROM PUBLIC"
    )
    connection.execute(
        "REVOKE ALL ON TABLE tenant_context_used_assertions FROM PUBLIC"
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_set_tenant_context(text,text,bigint,text,text,text) FROM PUBLIC"
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_clear_tenant_context() FROM PUBLIC"
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_current_tenant_context() FROM PUBLIC"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_set_tenant_context(text,text,bigint,text,text,text) TO sentinel_app"
    )


def _migration_18(connection):
    """Keep tenant assertion control tables global and excluded from tenant RLS."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema_name = connection.execute("SELECT current_schema()").fetchone()[0]
    schema_sql = _pg_quote_identifier(schema_name)
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_lookup_provider(
             p_issuer text,p_requested_tenant text,p_subject text)
           RETURNS TABLE(id text,tenant_id text,issuer text,jwks_url text,
                         audience text,config_version integer,bootstrap_subject text)
           LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           BEGIN
             RETURN QUERY
             SELECT p.id,p.tenant_id,p.issuer,p.jwks_url,p.audience,
                    p.config_version,p.bootstrap_subject
             FROM provider_connections p
             JOIN tenants t ON t.id=p.tenant_id
             WHERE p.issuer=p_issuer
               AND p.status='active' AND t.status='active'
               AND (p_requested_tenant IS NULL OR p.tenant_id=p_requested_tenant)
               AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=p_subject);
           END;
           $sentinel$"""
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_lookup_provider(text,text,text) FROM PUBLIC"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_lookup_provider(text,text,text) TO sentinel_app"
    )
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_resolve_principal(
             p_provider_id text,p_tenant_id text,p_issuer text,
             p_config_version integer,p_subject text)
           RETURNS TABLE(provider_id text,config_version integer,
                         identity_id text,user_id text,
                         tenant_status text,user_status text,
                         identity_status text,membership_status text)
           LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           BEGIN
             RETURN QUERY
             SELECT p.id,p.config_version,e.id,u.id,
                    t.status,u.status,e.status,m.status
             FROM provider_connections p
             JOIN external_identities e ON e.tenant_id=p.tenant_id
               AND e.provider_connection_id=p.id
             JOIN users u ON u.id=e.user_id
             JOIN tenant_memberships m ON m.tenant_id=e.tenant_id
               AND m.user_id=e.user_id
             JOIN tenants t ON t.id=m.tenant_id
             WHERE p.id=p_provider_id AND p.tenant_id=p_tenant_id
               AND p.issuer=p_issuer AND p.status='active'
               AND p.config_version=p_config_version
               AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=p_subject)
               AND e.subject=p_subject;
           END;
           $sentinel$"""
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_resolve_principal(text,text,text,integer,text) FROM PUBLIC"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_resolve_principal(text,text,text,integer,text) TO sentinel_app"
    )
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_lookup_permissions(
             p_tenant_id text,p_user_id text)
           RETURNS TABLE(permission_code text)
           LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           BEGIN
             RETURN QUERY
             SELECT DISTINCT rp.permission_code
             FROM membership_role_grants g
             JOIN tenant_memberships m ON m.tenant_id=g.tenant_id
               AND m.user_id=g.user_id AND m.status='active'
             JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
             JOIN role_permissions rp ON rp.role_id=r.id
             WHERE g.tenant_id=p_tenant_id AND g.user_id=p_user_id
               AND g.revoked_at IS NULL;
           END;
           $sentinel$"""
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_lookup_permissions(text,text) FROM PUBLIC"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_lookup_permissions(text,text) TO sentinel_app"
    )
    for table in (
        "tenant_context_keys",
        "tenant_context_sessions",
        "tenant_context_used_assertions",
    ):
        if _table_exists(connection, table):
            quoted = _pg_quote_identifier(table)
            connection.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {quoted}")
            connection.execute(f"ALTER TABLE {quoted} NO FORCE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {quoted} DISABLE ROW LEVEL SECURITY")
            connection.execute(f"REVOKE ALL ON TABLE {quoted} FROM PUBLIC")
            connection.execute(f"REVOKE ALL ON TABLE {quoted} FROM sentinel_app")
    connection.execute(
        "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM sentinel_app"
    )
    connection.execute(
        "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM sentinel_app"
    )
    for table in _postgres_tenant_tables(connection):
        quoted = _pg_quote_identifier(table)
        connection.execute(
            f"GRANT SELECT, INSERT, UPDATE ON TABLE {quoted} TO sentinel_app"
        )
    for table in (
        "users",
        "asset_types",
        "asset_relationship_types",
        "permissions",
        "role_permissions",
    ):
        if _table_exists(connection, table):
            connection.execute(
                f"GRANT SELECT ON TABLE {_pg_quote_identifier(table)} TO sentinel_app"
            )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_clear_tenant_context() TO sentinel_app"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_current_tenant_context() TO sentinel_app"
    )
    for table in _postgres_tenant_tables(connection):
        quoted_table = _pg_quote_identifier(table)
        tenant_column = "id" if table == "tenants" else "tenant_id"
        connection.execute(f"ALTER TABLE {quoted_table} ENABLE ROW LEVEL SECURITY")
        connection.execute(f"ALTER TABLE {quoted_table} FORCE ROW LEVEL SECURITY")
        connection.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {quoted_table}")
        connection.execute(
            f"CREATE POLICY tenant_isolation ON {quoted_table} FOR ALL "
            f"USING ({_pg_quote_identifier(tenant_column)}="
            "sentinel_current_tenant_context()) "
            f"WITH CHECK ({_pg_quote_identifier(tenant_column)}="
            "sentinel_current_tenant_context())"
        )


def _migration_19(connection):
    """Permit SECURITY DEFINER control-plane functions to inspect identity rows."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    owner_policies = (
        ("provider_connections", "tenant_id"),
        ("external_identities", "tenant_id"),
        ("tenant_memberships", "tenant_id"),
        ("membership_role_grants", "tenant_id"),
        ("roles", "tenant_id"),
        ("tenants", "id"),
    )
    for table, tenant_column in owner_policies:
        if not _table_exists(connection, table):
            continue
        quoted = _pg_quote_identifier(table)
        connection.execute(f"ALTER TABLE {quoted} ENABLE ROW LEVEL SECURITY")
        connection.execute(f"ALTER TABLE {quoted} FORCE ROW LEVEL SECURITY")
        connection.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {quoted}")
        connection.execute(
            f"CREATE POLICY tenant_isolation ON {quoted} FOR ALL "
            f"USING (current_user='sentinel_owner' OR "
            f"{_pg_quote_identifier(tenant_column)}=sentinel_current_tenant_context()) "
            f"WITH CHECK (current_user='sentinel_owner' OR "
            f"{_pg_quote_identifier(tenant_column)}=sentinel_current_tenant_context())"
        )


def _migration_16(connection):
    """Correct the pgcrypto HMAC argument order in the tenant assertion function."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema_name = connection.execute("SELECT current_schema()").fetchone()[0]
    schema_sql = _pg_quote_identifier(schema_name)
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_set_tenant_context(
             p_principal_id text,p_tenant_id text,p_expires_at bigint,
             p_nonce text,p_signature text,p_key_id text)
           RETURNS text LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           DECLARE
             key_row tenant_context_keys%ROWTYPE;
             expected_signature text;
             payload text;
             now_unix bigint;
           BEGIN
             IF p_principal_id IS NULL OR length(p_principal_id) NOT BETWEEN 1 AND 500
                OR p_tenant_id IS NULL OR length(p_tenant_id) NOT BETWEEN 1 AND 200
                OR p_nonce IS NULL OR length(p_nonce) NOT BETWEEN 16 AND 128
                OR p_signature IS NULL OR length(p_signature)!=64
                OR p_key_id IS NULL OR length(p_key_id)>128
                OR p_expires_at IS NULL THEN
               RAISE EXCEPTION USING ERRCODE='22023',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             now_unix=EXTRACT(EPOCH FROM clock_timestamp())::bigint;
             IF p_expires_at <= now_unix OR p_expires_at > now_unix+900 THEN
               RAISE EXCEPTION USING ERRCODE='22023',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             SELECT k.* INTO key_row
             FROM tenant_context_keys k
             WHERE k.key_id=p_key_id AND k.active=TRUE
               AND k.not_before<=clock_timestamp()
               AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp());
             IF NOT FOUND THEN
               RAISE EXCEPTION USING ERRCODE='28000',
                 MESSAGE='invalid tenant context key';
             END IF;
             payload='SENTINEL-TENANT-ASSERTION-V1'||chr(10)
                     ||p_principal_id||chr(10)||p_tenant_id||chr(10)
                     ||p_expires_at::text||chr(10)||p_nonce;
             expected_signature=encode(
               hmac(convert_to(payload,'UTF8'),decode(key_row.secret_hex,'hex'),'sha256'),
               'hex');
             IF expected_signature IS DISTINCT FROM lower(p_signature) THEN
               RAISE EXCEPTION USING ERRCODE='28000',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
             INSERT INTO tenant_context_sessions(
               backend_pid,principal_id,tenant_id,key_id,nonce,expires_at
             ) VALUES(
               pg_backend_pid(),p_principal_id,p_tenant_id,p_key_id,p_nonce,
               to_timestamp(p_expires_at)
             );
             IF NOT EXISTS (
               SELECT 1 FROM users u
               JOIN tenant_memberships m ON m.user_id=u.id
               JOIN tenants t ON t.id=m.tenant_id
               WHERE u.id=p_principal_id AND u.status='active'
                 AND m.tenant_id=p_tenant_id AND m.status='active'
                 AND t.status='active'
             ) THEN
               DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
               RAISE EXCEPTION USING ERRCODE='42501',
                 MESSAGE='unauthorized tenant context';
             END IF;
             INSERT INTO tenant_context_used_assertions(
               principal_id,nonce,tenant_id,key_id,expires_at
             ) VALUES(
               p_principal_id,p_nonce,p_tenant_id,p_key_id,
               to_timestamp(p_expires_at)
             );
             DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
             INSERT INTO tenant_context_sessions(
               backend_pid,principal_id,tenant_id,key_id,nonce,expires_at
             ) VALUES(
               pg_backend_pid(),p_principal_id,p_tenant_id,p_key_id,
               p_nonce,to_timestamp(p_expires_at)
             );
             RETURN p_tenant_id;
           END;
           $sentinel$"""
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_set_tenant_context(text,text,bigint,text,text,text) FROM PUBLIC"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_set_tenant_context(text,text,bigint,text,text,text) TO sentinel_app"
    )


def _migration_17(connection):
    """Allow membership lookup inside the signed assertion function under FORCE RLS."""
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema_name = connection.execute("SELECT current_schema()").fetchone()[0]
    schema_sql = _pg_quote_identifier(schema_name)
    connection.execute(
        f"""CREATE OR REPLACE FUNCTION sentinel_set_tenant_context(
             p_principal_id text,p_tenant_id text,p_expires_at bigint,
             p_nonce text,p_signature text,p_key_id text)
           RETURNS text LANGUAGE plpgsql SECURITY DEFINER
           SET search_path={schema_sql},public,pg_temp AS $sentinel$
           DECLARE
             key_row tenant_context_keys%ROWTYPE;
             expected_signature text;
             payload text;
             now_unix bigint;
             reused_session boolean;
           BEGIN
             IF p_principal_id IS NULL OR length(p_principal_id) NOT BETWEEN 1 AND 500
                OR p_tenant_id IS NULL OR length(p_tenant_id) NOT BETWEEN 1 AND 200
                OR p_nonce IS NULL OR length(p_nonce) NOT BETWEEN 16 AND 128
                OR p_signature IS NULL OR length(p_signature)!=64
                OR p_key_id IS NULL OR length(p_key_id)>128
                OR p_expires_at IS NULL THEN
               RAISE EXCEPTION USING ERRCODE='22023',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             now_unix=EXTRACT(EPOCH FROM clock_timestamp())::bigint;
             IF p_expires_at <= now_unix OR p_expires_at > now_unix+900 THEN
               RAISE EXCEPTION USING ERRCODE='22023',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             SELECT k.* INTO key_row
             FROM tenant_context_keys k
             WHERE k.key_id=p_key_id AND k.active=TRUE
               AND k.not_before<=clock_timestamp()
               AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp());
             IF NOT FOUND THEN
               RAISE EXCEPTION USING ERRCODE='28000',
                 MESSAGE='invalid tenant context key';
             END IF;
             payload='SENTINEL-TENANT-ASSERTION-V1'||chr(10)
                     ||p_principal_id||chr(10)||p_tenant_id||chr(10)
                     ||p_expires_at::text||chr(10)||p_nonce;
             expected_signature=encode(
               hmac(convert_to(payload,'UTF8'),decode(key_row.secret_hex,'hex'),'sha256'),
               'hex');
             IF expected_signature IS DISTINCT FROM lower(p_signature) THEN
               RAISE EXCEPTION USING ERRCODE='28000',
                 MESSAGE='invalid tenant context assertion';
             END IF;
             SELECT EXISTS(
               SELECT 1 FROM tenant_context_sessions
               WHERE backend_pid=pg_backend_pid()
                 AND principal_id=p_principal_id
                 AND tenant_id=p_tenant_id
                 AND nonce=p_nonce
                 AND expires_at>clock_timestamp()
             ) INTO reused_session;
             DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
             INSERT INTO tenant_context_sessions(
               backend_pid,principal_id,tenant_id,key_id,nonce,expires_at
             ) VALUES(
               pg_backend_pid(),p_principal_id,p_tenant_id,p_key_id,p_nonce,
               to_timestamp(p_expires_at)
             );
             IF NOT EXISTS (
               SELECT 1 FROM users u
               JOIN tenant_memberships m ON m.user_id=u.id
               JOIN tenants t ON t.id=m.tenant_id
               WHERE u.id=p_principal_id AND u.status='active'
                 AND m.tenant_id=p_tenant_id AND m.status='active'
                 AND t.status='active'
             ) THEN
               DELETE FROM tenant_context_sessions WHERE backend_pid=pg_backend_pid();
               RAISE EXCEPTION USING ERRCODE='42501',
                 MESSAGE='unauthorized tenant context';
             END IF;
             IF NOT reused_session THEN
               INSERT INTO tenant_context_used_assertions(
                 principal_id,nonce,tenant_id,key_id,expires_at
               ) VALUES(
                 p_principal_id,p_nonce,p_tenant_id,p_key_id,
                 to_timestamp(p_expires_at)
               );
             END IF;
             RETURN p_tenant_id;
           END;
           $sentinel$"""
    )
    connection.execute(
        "REVOKE ALL ON FUNCTION sentinel_set_tenant_context(text,text,bigint,text,text,text) FROM PUBLIC"
    )
    connection.execute(
        "GRANT EXECUTE ON FUNCTION sentinel_set_tenant_context(text,text,bigint,text,text,text) TO sentinel_app"
    )


def _migration_20(connection):
    """Add controlled tenant retention without changing immutable evidence rows."""
    from backend.database.retention_schema import install_retention_schema

    install_retention_schema(connection, _pg_quote_identifier)


def _migration_21(connection):
    """Preserve permanent outbox identities while archiving completed payloads."""
    from backend.database.outbox_schema import install_outbox_archive

    install_outbox_archive(connection, _pg_quote_identifier)


def _migration_22(connection):
    """Add transaction-bound PostgreSQL collector authorization."""
    from backend.database.workload_schema import install_workload_context

    install_workload_context(connection, _pg_quote_identifier)


def _migration_23(connection):
    """Create tenant-scoped investigation drafts and their retained alert links."""
    connection.execute(
        """CREATE TABLE investigation_cases (
               tenant_id TEXT NOT NULL,
               case_id TEXT NOT NULL,
               title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 200),
               created_by TEXT NOT NULL,
               created_at TEXT NOT NULL,
               PRIMARY KEY(tenant_id,case_id),
               FOREIGN KEY(tenant_id,created_by) REFERENCES tenant_memberships(tenant_id,user_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE investigation_case_alerts (
               tenant_id TEXT NOT NULL,
               case_id TEXT NOT NULL,
               alert_id TEXT NOT NULL,
               linked_by TEXT NOT NULL,
               linked_at TEXT NOT NULL,
               PRIMARY KEY(tenant_id,case_id,alert_id),
               FOREIGN KEY(tenant_id,case_id) REFERENCES investigation_cases(tenant_id,case_id),
               FOREIGN KEY(tenant_id,alert_id) REFERENCES detection_alerts(tenant_id,alert_id),
               FOREIGN KEY(tenant_id,linked_by) REFERENCES tenant_memberships(tenant_id,user_id)
           )"""
    )
    for table in ("investigation_cases", "investigation_case_alerts"):
        for operation in ("UPDATE", "DELETE"):
            connection.execute(
                f"CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table} "
                "BEGIN SELECT RAISE(ABORT,'investigation records are immutable'); END"
            )
        if getattr(connection, "dialect", None) == "postgresql":
            connection.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            connection.execute(
                f"CREATE POLICY tenant_isolation ON {table} "
                "USING (tenant_id=sentinel_current_tenant_context()) "
                "WITH CHECK (tenant_id=sentinel_current_tenant_context())"
            )
            connection.execute(f"GRANT SELECT, INSERT ON {table} TO sentinel_app")
    for permission, description in (
        ("cases:create", "Create tenant investigation drafts"),
        ("cases:read", "Read tenant investigation drafts"),
        ("cases:link", "Link alerts to tenant investigation drafts"),
    ):
        connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)",
                           (permission, description))
        connection.execute(
            """INSERT INTO role_permissions(role_id,permission_code)
               SELECT id,? FROM roles WHERE name IN ('tenant_admin','security_analyst')""",
            (permission,),
        )


def _migration_24(connection):
    """Add current investigation state without rewriting v23 draft records."""
    connection.execute(
        """CREATE TABLE investigation_case_state (
               tenant_id TEXT NOT NULL,
               case_id TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('open','closed','cancelled')),
               revision INTEGER NOT NULL CHECK(revision >= 2),
               updated_at TEXT NOT NULL,
               PRIMARY KEY(tenant_id,case_id),
               FOREIGN KEY(tenant_id,case_id) REFERENCES investigation_cases(tenant_id,case_id)
           )"""
    )
    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute("ALTER TABLE investigation_case_state ENABLE ROW LEVEL SECURITY")
        connection.execute("ALTER TABLE investigation_case_state FORCE ROW LEVEL SECURITY")
        connection.execute(
            """CREATE POLICY tenant_isolation ON investigation_case_state
               USING (tenant_id=sentinel_current_tenant_context())
               WITH CHECK (tenant_id=sentinel_current_tenant_context())"""
        )
        connection.execute("GRANT SELECT, INSERT ON investigation_case_state TO sentinel_app")
        connection.execute(
            "GRANT UPDATE(status,revision,updated_at) ON investigation_case_state TO sentinel_app"
        )
    connection.execute(
        "INSERT INTO permissions(code,description) VALUES('cases:transition', 'Change investigation state')"
    )
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'cases:transition' FROM roles WHERE name IN ('tenant_admin','security_analyst')"""
    )


def _migration_25(connection):
    install_response_ledger(connection)


def _migration_26(connection):
    install_capability_schema(connection)


def _migration_27(connection):
    """Install the bound-collector metadata function used by signed ingestion."""
    from backend.database.workload_schema import install_bound_collector_metadata

    install_bound_collector_metadata(connection, _pg_quote_identifier)


def _migration_28(connection):
    """Threat intelligence: tenant indicators, feed run history, permissions (W2.1)."""
    connection.execute(
        """CREATE TABLE threat_indicators (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               indicator_id TEXT NOT NULL,
               indicator_type TEXT NOT NULL
                   CHECK(indicator_type IN ('ip','domain','url','sha256','sha1','md5')),
               value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 2048),
               source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 64),
               verdict TEXT NOT NULL CHECK(verdict IN ('malicious','suspicious')),
               confidence INTEGER NOT NULL CHECK(confidence BETWEEN 0 AND 100),
               tags_json TEXT NOT NULL DEFAULT '[]',
               status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
               first_seen TEXT NOT NULL,
               last_seen TEXT NOT NULL,
               expires_at TEXT NOT NULL,
               revoked_by TEXT,
               revoked_at TEXT,
               PRIMARY KEY(tenant_id,indicator_id),
               UNIQUE(tenant_id,indicator_type,value,source)
           )"""
    )
    connection.execute(
        """CREATE TABLE threat_feed_runs (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               run_id TEXT NOT NULL,
               feed_id TEXT NOT NULL CHECK(length(feed_id) BETWEEN 1 AND 64),
               actor_id TEXT NOT NULL,
               started_at TEXT NOT NULL,
               finished_at TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('succeeded','failed')),
               fetched INTEGER NOT NULL CHECK(fetched >= 0),
               stored INTEGER NOT NULL CHECK(stored >= 0),
               rejected INTEGER NOT NULL CHECK(rejected >= 0),
               error TEXT CHECK(error IS NULL OR length(error) <= 300),
               PRIMARY KEY(tenant_id,run_id)
           )"""
    )
    for operation in ("UPDATE", "DELETE"):
        connection.execute(
            f"CREATE TRIGGER threat_feed_runs_no_{operation.lower()} BEFORE {operation} ON threat_feed_runs "
            "BEGIN SELECT RAISE(ABORT,'feed run records are immutable'); END"
        )
    connection.execute(
        "CREATE TRIGGER threat_indicators_no_delete BEFORE DELETE ON threat_indicators "
        "BEGIN SELECT RAISE(ABORT,'indicators are revoked, not deleted'); END"
    )
    if getattr(connection, "dialect", None) == "postgresql":
        for table in ("threat_indicators", "threat_feed_runs"):
            connection.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            connection.execute(
                f"CREATE POLICY tenant_isolation ON {table} "
                "USING (tenant_id=sentinel_current_tenant_context()) "
                "WITH CHECK (tenant_id=sentinel_current_tenant_context())"
            )
            # Start from no privileges: schema default privileges would otherwise
            # give sentinel_app UPDATE on every column (including value/tenant_id).
            connection.execute(f"REVOKE ALL ON {table} FROM sentinel_app")
            connection.execute(f"GRANT SELECT, INSERT ON {table} TO sentinel_app")
        connection.execute(
            "GRANT UPDATE(verdict,confidence,tags_json,last_seen,expires_at,status,revoked_by,revoked_at) "
            "ON threat_indicators TO sentinel_app"
        )
        # Signed ingestion runs detection under the collector context, which may
        # only read its own tenant's indicators (read-only, for matching).
        connection.execute(
            """CREATE POLICY collector_select ON threat_indicators FOR SELECT TO sentinel_app
               USING (EXISTS (SELECT 1 FROM sentinel_collector_context() c
                              WHERE c.tenant_id=threat_indicators.tenant_id))"""
        )
    for permission, description, roles in (
        ("threat_intel:read", "Read tenant threat intelligence indicators and feed runs",
         ("tenant_admin", "security_analyst", "read_only")),
        ("threat_intel:manage", "Sync feeds, import and revoke tenant threat indicators",
         ("tenant_admin", "security_analyst")),
    ):
        connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)",
                           (permission, description))
        placeholders = ",".join("?" for _ in roles)
        connection.execute(
            f"""INSERT INTO role_permissions(role_id,permission_code)
                SELECT id,? FROM roles WHERE name IN ({placeholders})""",
            (permission, *roles),
        )


def _migration_29(connection):
    """Vulnerability management: findings per asset, CISA KEV, scan runs (W2.2)."""
    connection.execute(
        """CREATE TABLE vulnerability_findings (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               finding_id TEXT NOT NULL,
               asset_id TEXT NOT NULL,
               scanner TEXT NOT NULL CHECK(scanner IN ('trivy')),
               cve_id TEXT NOT NULL CHECK(length(cve_id) BETWEEN 13 AND 20),
               package TEXT NOT NULL CHECK(length(package) BETWEEN 1 AND 256),
               installed_version TEXT NOT NULL DEFAULT '' CHECK(length(installed_version) <= 256),
               fixed_version TEXT NOT NULL DEFAULT '' CHECK(length(fixed_version) <= 256),
               severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low','unknown')),
               cvss REAL CHECK(cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
               title TEXT NOT NULL DEFAULT '' CHECK(length(title) <= 300),
               status TEXT NOT NULL CHECK(status IN ('open','fixed')),
               first_seen TEXT NOT NULL,
               last_seen TEXT NOT NULL,
               fixed_at TEXT,
               PRIMARY KEY(tenant_id,finding_id),
               UNIQUE(tenant_id,asset_id,scanner,cve_id,package),
               FOREIGN KEY(tenant_id,asset_id) REFERENCES assets(tenant_id,id)
           )"""
    )
    connection.execute(
        """CREATE TABLE kev_catalog (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               cve_id TEXT NOT NULL CHECK(length(cve_id) BETWEEN 13 AND 20),
               vendor_project TEXT NOT NULL DEFAULT '' CHECK(length(vendor_project) <= 200),
               product TEXT NOT NULL DEFAULT '' CHECK(length(product) <= 200),
               name TEXT NOT NULL DEFAULT '' CHECK(length(name) <= 300),
               date_added TEXT NOT NULL,
               ransomware_use TEXT NOT NULL CHECK(ransomware_use IN ('known','unknown')),
               synced_at TEXT NOT NULL,
               PRIMARY KEY(tenant_id,cve_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE vulnerability_scan_runs (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               run_id TEXT NOT NULL,
               kind TEXT NOT NULL CHECK(kind IN ('scan','kev_sync')),
               asset_id TEXT,
               scanner TEXT NOT NULL CHECK(length(scanner) BETWEEN 1 AND 32),
               actor_id TEXT NOT NULL,
               started_at TEXT NOT NULL,
               finished_at TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('succeeded','failed')),
               total INTEGER NOT NULL CHECK(total >= 0),
               opened INTEGER NOT NULL CHECK(opened >= 0),
               fixed INTEGER NOT NULL CHECK(fixed >= 0),
               rejected INTEGER NOT NULL CHECK(rejected >= 0),
               error TEXT CHECK(error IS NULL OR length(error) <= 300),
               PRIMARY KEY(tenant_id,run_id)
           )"""
    )
    for operation in ("UPDATE", "DELETE"):
        connection.execute(
            f"CREATE TRIGGER vulnerability_scan_runs_no_{operation.lower()} BEFORE {operation} "
            "ON vulnerability_scan_runs BEGIN SELECT RAISE(ABORT,'scan run records are immutable'); END"
        )
    for table in ("vulnerability_findings", "kev_catalog"):
        connection.execute(
            f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
            f"BEGIN SELECT RAISE(ABORT,'{table} rows are never deleted'); END"
        )
    if getattr(connection, "dialect", None) == "postgresql":
        for table in ("vulnerability_findings", "kev_catalog", "vulnerability_scan_runs"):
            connection.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            connection.execute(
                f"CREATE POLICY tenant_isolation ON {table} "
                "USING (tenant_id=sentinel_current_tenant_context()) "
                "WITH CHECK (tenant_id=sentinel_current_tenant_context())"
            )
            # Start from no privileges (schema default privileges would grant
            # table-wide UPDATE), then grant exactly what the service needs.
            connection.execute(f"REVOKE ALL ON {table} FROM sentinel_app")
            connection.execute(f"GRANT SELECT, INSERT ON {table} TO sentinel_app")
        connection.execute(
            "GRANT UPDATE(installed_version,fixed_version,severity,cvss,title,status,last_seen,fixed_at) "
            "ON vulnerability_findings TO sentinel_app"
        )
        connection.execute(
            "GRANT UPDATE(vendor_project,product,name,date_added,ransomware_use,synced_at) "
            "ON kev_catalog TO sentinel_app"
        )
    for permission, description, roles in (
        ("vulnerabilities:read", "Read tenant vulnerability findings, KEV status and asset risk",
         ("tenant_admin", "security_analyst", "asset_manager", "read_only")),
        ("vulnerabilities:manage", "Import scanner reports and sync the CISA KEV catalog",
         ("tenant_admin", "security_analyst", "asset_manager")),
    ):
        connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)",
                           (permission, description))
        placeholders = ",".join("?" for _ in roles)
        connection.execute(
            f"""INSERT INTO role_permissions(role_id,permission_code)
                SELECT id,? FROM roles WHERE name IN ({placeholders})""",
            (permission, *roles),
        )


_APPEND_ONLY_TABLES = (
    "accepted_ingestion_usage", "case_incident_decisions", "investigation_case_alerts",
    "investigation_case_state", "investigation_cases", "response_approvals",
    "response_recommendations", "tenant_feature_revisions",
)


def _migration_30(connection):
    """Least privilege for sentinel_app (G2.5).

    Older hardening granted table-wide UPDATE to every tenant table and left schema
    default privileges that do the same for each new table. Append-only tables never
    need UPDATE (their triggers reject it anyway); investigation_case_state keeps only
    the three columns its revision-checked upsert sets. Outbox identity rows are
    written by owner triggers, never by the app. New tables now start with no
    privileges; every migration grants exactly what it needs (as v28/v29 do).
    """
    if getattr(connection, "dialect", None) != "postgresql":
        return
    schema = connection.execute("SELECT current_schema()").fetchone()[0]
    quoted_schema = _pg_quote_identifier(schema)
    for table in _APPEND_ONLY_TABLES:
        if _table_exists(connection, table):
            connection.execute(f"REVOKE UPDATE ON {_pg_quote_identifier(table)} FROM sentinel_app")
    if _table_exists(connection, "investigation_case_state"):
        # A table-level REVOKE also removes column privileges: restore exactly these.
        connection.execute(
            "GRANT UPDATE(status,revision,updated_at) ON investigation_case_state TO sentinel_app")
    for table in ("event_outbox_identities", "correlation_outbox_identities"):
        if _table_exists(connection, table):
            connection.execute(
                f"REVOKE INSERT, UPDATE, DELETE ON {_pg_quote_identifier(table)} FROM sentinel_app")
    owner = connection.execute("SELECT current_user").fetchone()[0]
    connection.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {_pg_quote_identifier(owner)} IN SCHEMA {quoted_schema} "
        "REVOKE ALL ON TABLES FROM sentinel_app")


def _migration_31(connection):
    """Detection tuning per tenant (H2b): rule settings + history, exceptions, suppression key."""
    connection.execute(
        """CREATE TABLE detection_rule_settings (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               rule_id TEXT NOT NULL CHECK(length(rule_id) BETWEEN 1 AND 80),
               enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
               severity TEXT CHECK(severity IS NULL OR severity IN ('info','low','medium','high','critical')),
               threshold INTEGER CHECK(threshold IS NULL OR threshold BETWEEN 1 AND 1000),
               window_seconds INTEGER CHECK(window_seconds IS NULL OR window_seconds BETWEEN 60 AND 86400),
               suppress_fields TEXT CHECK(suppress_fields IS NULL OR length(suppress_fields) <= 300),
               suppress_window_seconds INTEGER CHECK(suppress_window_seconds IS NULL
                                                     OR suppress_window_seconds BETWEEN 60 AND 86400),
               revision INTEGER NOT NULL CHECK(revision >= 1),
               updated_by TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
               PRIMARY KEY(tenant_id,rule_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE detection_rule_setting_history (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               change_id TEXT NOT NULL,
               rule_id TEXT NOT NULL,
               revision INTEGER NOT NULL,
               before_json TEXT,
               after_json TEXT NOT NULL,
               changed_by TEXT NOT NULL,
               changed_at TEXT NOT NULL,
               reason TEXT NOT NULL,
               PRIMARY KEY(tenant_id,change_id),
               UNIQUE(tenant_id,rule_id,revision)
           )"""
    )
    connection.execute(
        """CREATE TABLE detection_exceptions (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               exception_id TEXT NOT NULL,
               rule_id TEXT NOT NULL CHECK(length(rule_id) BETWEEN 1 AND 80),
               field TEXT NOT NULL CHECK(length(field) BETWEEN 1 AND 64),
               match_type TEXT NOT NULL CHECK(match_type IN ('eq','cidr')),
               value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 256),
               reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
               created_by TEXT NOT NULL,
               created_at TEXT NOT NULL,
               expires_at TEXT NOT NULL,
               revoked_by TEXT,
               revoked_at TEXT,
               PRIMARY KEY(tenant_id,exception_id)
           )"""
    )
    connection.execute("ALTER TABLE detection_alerts ADD COLUMN suppression_key TEXT")
    for operation in ("UPDATE", "DELETE"):
        connection.execute(
            f"CREATE TRIGGER detection_rule_setting_history_no_{operation.lower()} BEFORE {operation} "
            "ON detection_rule_setting_history BEGIN SELECT RAISE(ABORT,'tuning history is append-only'); END"
        )
    for table in ("detection_rule_settings", "detection_exceptions"):
        connection.execute(
            f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
            f"BEGIN SELECT RAISE(ABORT,'{table} rows are never deleted'); END"
        )
    if getattr(connection, "dialect", None) == "postgresql":
        tables = ("detection_rule_settings", "detection_rule_setting_history", "detection_exceptions")
        for table in tables:
            connection.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            connection.execute(
                f"CREATE POLICY tenant_isolation ON {table} "
                "USING (tenant_id=sentinel_current_tenant_context()) "
                "WITH CHECK (tenant_id=sentinel_current_tenant_context())"
            )
            connection.execute(f"REVOKE ALL ON {table} FROM sentinel_app")
            connection.execute(f"GRANT SELECT, INSERT ON {table} TO sentinel_app")
        connection.execute(
            "GRANT UPDATE(enabled,severity,threshold,window_seconds,suppress_fields,suppress_window_seconds,"
            "revision,updated_by,updated_at,reason) ON detection_rule_settings TO sentinel_app")
        connection.execute("GRANT UPDATE(revoked_by,revoked_at) ON detection_exceptions TO sentinel_app")
        # Signed ingestion runs detection under the collector context: it may READ its own
        # tenant's tuning (to apply it) but never change it.
        for table in ("detection_rule_settings", "detection_exceptions"):
            connection.execute(
                f"""CREATE POLICY collector_select ON {table} FOR SELECT TO sentinel_app
                    USING (EXISTS (SELECT 1 FROM sentinel_collector_context() c
                                   WHERE c.tenant_id={table}.tenant_id))""")
    connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)",
                       ("detections:tune", "Change detection rule settings and exceptions for the tenant"))
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'detections:tune' FROM roles WHERE name IN ('tenant_admin','security_analyst')""")


def _migration_32(connection):
    """Two-person approval for weakening protected detection rules (H2b part B)."""
    connection.execute(
        """CREATE TABLE detection_tuning_requests (
               tenant_id TEXT NOT NULL REFERENCES tenants(id),
               request_id TEXT NOT NULL,
               rule_id TEXT NOT NULL CHECK(length(rule_id) BETWEEN 1 AND 80),
               change_json TEXT NOT NULL CHECK(length(change_json) <= 2000),
               reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
               base_revision INTEGER NOT NULL CHECK(base_revision >= 0),
               requested_by TEXT NOT NULL,
               requested_at TEXT NOT NULL,
               expires_at TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected')),
               decided_by TEXT,
               decided_at TEXT,
               decision_reason TEXT CHECK(decision_reason IS NULL OR length(decision_reason) <= 500),
               PRIMARY KEY(tenant_id,request_id),
               CHECK(decided_by IS NULL OR decided_by <> requested_by)
           )"""
    )
    connection.execute(
        "CREATE TRIGGER detection_tuning_requests_no_delete BEFORE DELETE ON detection_tuning_requests "
        "BEGIN SELECT RAISE(ABORT,'tuning requests are never deleted'); END"
    )
    if getattr(connection, "dialect", None) == "postgresql":
        connection.execute("ALTER TABLE detection_tuning_requests ENABLE ROW LEVEL SECURITY")
        connection.execute("ALTER TABLE detection_tuning_requests FORCE ROW LEVEL SECURITY")
        connection.execute(
            "CREATE POLICY tenant_isolation ON detection_tuning_requests "
            "USING (tenant_id=sentinel_current_tenant_context()) "
            "WITH CHECK (tenant_id=sentinel_current_tenant_context())"
        )
        connection.execute("REVOKE ALL ON detection_tuning_requests FROM sentinel_app")
        connection.execute("GRANT SELECT, INSERT ON detection_tuning_requests TO sentinel_app")
        connection.execute(
            "GRANT UPDATE(status,decided_by,decided_at,decision_reason) ON detection_tuning_requests TO sentinel_app")


def _migrate_postgresql(connection):
    """Apply the shared, ordered schema migrations to a fresh PostgreSQL DB."""
    has_history = _table_exists(connection, "schema_migrations")
    connection.commit()
    if not has_history:
        with transaction(connection):
            connection.execute(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, "
                "applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
            )
    applied = {row[0] for row in connection.execute("SELECT version FROM schema_migrations")}
    connection.commit()
    migrations = (
        (1, _migration_1), (2, _migration_2), (3, _migration_3),
        (4, _migration_4), (5, _migration_5),
        (6, _migration_6), (7, _migration_7), (8, _migration_8),
        (9, _migration_9), (10, _migration_10), (11, _migration_11),
        (12, _migration_12), (13, _migration_13), (14, _migration_14),
        (15, _migration_15), (16, _migration_16),
        (17, _migration_17),
        (18, _migration_18),
        (19, _migration_19), (20, _migration_20), (21, _migration_21), (22, _migration_22),
        (23, _migration_23), (24, _migration_24), (25, _migration_25), (26, _migration_26),
        (27, _migration_27), (28, _migration_28), (29, _migration_29),
        (30, _migration_30), (31, _migration_31), (32, _migration_32),
    )
    for version, migration in migrations:
        if version in applied:
            continue
        with transaction(connection):
            migration(connection)
            connection.execute("INSERT INTO schema_migrations(version) VALUES(?)", (version,))
        applied.add(version)
    version = connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0
    connection.commit()
    return version


def migrate(connection=None):
    owned = connection is None
    conn = connection or get_connection()
    try:
        if getattr(conn, "dialect", None) == "postgresql":
            return _migrate_postgresql(conn)
        database_file = conn.execute("PRAGMA database_list").fetchone()[2]
        conn.execute("PRAGMA foreign_keys = ON")
        if not _table_exists(conn, "schema_migrations"):
            _verified_backup(conn)
        if database_file:
            os.chmod(database_file, 0o600)
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        applied = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
        if 1 not in applied:
            with transaction(conn):
                _migration_1(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(1)")
            applied.add(1)
        if 2 not in applied:
            _verified_phase2a_backup(conn)
            with transaction(conn):
                _migration_2(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(2)")
            applied.add(2)
        if 3 not in applied:
            _verified_v3_backup(conn)
            with transaction(conn):
                _migration_3(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(3)")
            applied.add(3)
        if 4 not in applied:
            _verified_v4_backup(conn)
            with transaction(conn):
                _migration_4(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(4)")
            applied.add(4)
        if 5 not in applied:
            _verified_v5_backup(conn)
            with transaction(conn):
                _migration_5(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(5)")
            applied.add(5)
        if 6 not in applied:
            _verified_v6_backup(conn)
            with transaction(conn):
                _migration_6(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(6)")
            applied.add(6)
        if 7 not in applied:
            with transaction(conn):
                _migration_7(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(7)")
            applied.add(7)
        if 8 not in applied:
            with transaction(conn):
                _migration_8(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(8)")
            applied.add(8)
        if 9 not in applied:
            with transaction(conn):
                _migration_9(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(9)")
            applied.add(9)
        if 10 not in applied:
            with transaction(conn):
                _migration_10(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(10)")
            applied.add(10)
        if 11 not in applied:
            with transaction(conn):
                _migration_11(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(11)")
            applied.add(11)
        if 12 not in applied:
            _verified_retention_or_correlation_backup(conn, 12)
            with transaction(conn):
                _migration_12(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(12)")
            applied.add(12)
        if 13 not in applied:
            _verified_retention_or_correlation_backup(conn, 13)
            with transaction(conn):
                _migration_13(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(13)")
            applied.add(13)
        if 14 not in applied:
            with transaction(conn):
                _migration_14(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(14)")
            applied.add(14)
        if 15 not in applied:
            with transaction(conn):
                _migration_15(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(15)")
            applied.add(15)
        if 16 not in applied:
            with transaction(conn):
                _migration_16(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(16)")
            applied.add(16)
        if 17 not in applied:
            with transaction(conn):
                _migration_17(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(17)")
            applied.add(17)
        if 18 not in applied:
            with transaction(conn):
                _migration_18(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(18)")
            applied.add(18)
        if 19 not in applied:
            with transaction(conn):
                _migration_19(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(19)")
        if 20 not in applied:
            with transaction(conn):
                _migration_20(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(20)")
        if 21 not in applied:
            with transaction(conn):
                _migration_21(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(21)")
        if 22 not in applied:
            with transaction(conn):
                _migration_22(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(22)")
        if 23 not in applied:
            with transaction(conn):
                _migration_23(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(23)")

        if 24 not in applied:
            with transaction(conn):
                _migration_24(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(24)")

        if 25 not in applied:
            with transaction(conn):
                _migration_25(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(25)")

        if 26 not in applied:
            with transaction(conn):
                _migration_26(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(26)")

        if 27 not in applied:
            with transaction(conn):
                _migration_27(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(27)")

        if 28 not in applied:
            with transaction(conn):
                _migration_28(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(28)")

        if 29 not in applied:
            with transaction(conn):
                _migration_29(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(29)")

        if 30 not in applied:
            with transaction(conn):
                _migration_30(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(30)")

        if 31 not in applied:
            with transaction(conn):
                _migration_31(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(31)")

        if 32 not in applied:
            with transaction(conn):
                _migration_32(conn)
                conn.execute("INSERT INTO schema_migrations(version) VALUES(32)")

        return conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0
    finally:
        if owned:
            conn.close()


def create_tables():
    """Backward-compatible alias for the old startup hook."""
    return migrate()


if __name__ == "__main__":
    print(f"Database migrations applied through version {migrate()}")
