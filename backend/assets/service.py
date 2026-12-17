import uuid

from fastapi import HTTPException

from backend.assets.repository import get_asset
from backend.audit.service import record_audit
from backend.database.connection import get_connection, transaction

_ALLOWED_TRANSITIONS = {
    "discovered": {"active", "inactive", "decommissioned"},
    "active": {"inactive", "under_maintenance", "decommissioned"},
    "inactive": {"active", "under_maintenance", "decommissioned"},
    "under_maintenance": {"active", "inactive", "decommissioned"},
    "decommissioned": set(),
}


def _identifier_value(identifier):
    value = identifier.value
    return str(value) if identifier.type == "ip" else value


def create_asset(tenant_id, actor_id, payload, *, request_id=None, source_ip=None, source="manual"):
    connection = get_connection()
    asset_id = "ast_" + uuid.uuid4().hex
    try:
        with transaction(connection):
            # Maintain an integer alias so the original /assets response shape
            # continues to work for assets created through either API.
            legacy_id = connection.execute(
                "SELECT COALESCE(MAX(legacy_id),0)+1 FROM assets WHERE tenant_id=?", (tenant_id,)
            ).fetchone()[0]
            if payload.owner_user_id and not connection.execute(
                "SELECT 1 FROM tenant_memberships WHERE tenant_id=? AND user_id=? AND status='active'",
                (tenant_id, payload.owner_user_id),
            ).fetchone():
                raise HTTPException(status_code=422, detail="Owner must be an active member of this tenant")
            connection.execute(
                """INSERT INTO assets(tenant_id,id,legacy_id,asset_type,name,description,lifecycle_state,criticality,
                   environment,owner_user_id,owner_team,source,operating_system,software_version,hostname)
                   VALUES(?,?,?,?,?,?,'active',?,?,?,?,?,?,?,?)""",
                (tenant_id, asset_id, legacy_id, payload.asset_type, payload.name, payload.description,
                 payload.criticality, payload.environment, payload.owner_user_id, payload.owner_team,
                 source, payload.operating_system, payload.software_version, payload.hostname),
            )
            identifiers = list(payload.identifiers)
            if payload.hostname and not any(i.type in ("hostname", "fqdn") for i in identifiers):
                from backend.models.asset import AssetIdentifier
                identifiers.append(AssetIdentifier(type="hostname", value=payload.hostname))
            for identifier in identifiers:
                connection.execute(
                    "INSERT OR IGNORE INTO asset_identifiers(tenant_id,asset_id,identifier_type,identifier_value,source) VALUES(?,?,?,?,?)",
                    (tenant_id, asset_id, identifier.type, _identifier_value(identifier), source),
                )
            for tag in payload.tags:
                connection.execute("INSERT INTO asset_tags(tenant_id,asset_id,tag) VALUES(?,?,?)", (tenant_id, asset_id, tag))
            created = get_asset(connection, tenant_id, asset_id)
            record_audit(connection, tenant_id=tenant_id, actor_id=actor_id, action="asset.created",
                         resource_type="asset", resource_id=asset_id, request_id=request_id,
                         source_ip=source_ip, after=created)
        return created
    finally:
        connection.close()


def patch_asset(tenant_id, actor_id, asset_id, payload, expected_version, *, request_id=None, source_ip=None):
    connection = get_connection()
    try:
        with transaction(connection):
            before = get_asset(connection, tenant_id, asset_id)
            if before is None:
                raise HTTPException(status_code=404, detail="Asset not found")
            if before["version"] != expected_version:
                raise HTTPException(status_code=409, detail="Asset version conflict")
            changes = payload.model_dump(exclude_unset=True)
            tags = changes.pop("tags", None)
            if "lifecycle_state" in changes and changes["lifecycle_state"] != before["lifecycle_state"]:
                if changes["lifecycle_state"] not in _ALLOWED_TRANSITIONS[before["lifecycle_state"]]:
                    raise HTTPException(status_code=409, detail="Invalid lifecycle transition")
            if changes.get("owner_user_id") and not connection.execute(
                "SELECT 1 FROM tenant_memberships WHERE tenant_id=? AND user_id=? AND status='active'",
                (tenant_id, changes["owner_user_id"]),
            ).fetchone():
                raise HTTPException(status_code=422, detail="Owner must be an active member of this tenant")
            if changes.get("hostname"):
                from backend.models.asset import AssetIdentifier
                hostname = AssetIdentifier(type="hostname", value=changes["hostname"]).value
                changes["hostname"] = hostname
                connection.execute("DELETE FROM asset_identifiers WHERE tenant_id=? AND asset_id=? AND identifier_type IN ('hostname','fqdn')", (tenant_id, asset_id))
                connection.execute("INSERT INTO asset_identifiers(tenant_id,asset_id,identifier_type,identifier_value,source) VALUES(?,?,'hostname',?,'manual')", (tenant_id, asset_id, hostname))
            if changes:
                assignments = ",".join(f"{field}=?" for field in changes)
                connection.execute(
                    f"UPDATE assets SET {assignments},updated_at=CURRENT_TIMESTAMP,version=version+1 WHERE tenant_id=? AND id=? AND version=?",
                    (*changes.values(), tenant_id, asset_id, expected_version),
                )
            if tags is not None:
                normalized = [tag.strip().lower() for tag in tags]
                if any(not tag or len(tag) > 64 for tag in normalized) or len(set(normalized)) != len(normalized):
                    raise HTTPException(status_code=422, detail="Invalid tags")
                connection.execute("DELETE FROM asset_tags WHERE tenant_id=? AND asset_id=?", (tenant_id, asset_id))
                connection.executemany("INSERT INTO asset_tags(tenant_id,asset_id,tag) VALUES(?,?,?)", [(tenant_id, asset_id, tag) for tag in normalized])
                if not changes:
                    connection.execute("UPDATE assets SET updated_at=CURRENT_TIMESTAMP,version=version+1 WHERE tenant_id=? AND id=?", (tenant_id, asset_id))
            after = get_asset(connection, tenant_id, asset_id)
            record_audit(connection, tenant_id=tenant_id, actor_id=actor_id, action="asset.updated",
                         resource_type="asset", resource_id=asset_id, request_id=request_id,
                         source_ip=source_ip, before=before, after=after)
        return after
    finally:
        connection.close()


def retire_asset(tenant_id, actor_id, asset_id, expected_version, *, request_id=None, source_ip=None):
    from backend.models.asset import AssetPatchRequest
    return patch_asset(tenant_id, actor_id, asset_id,
                       AssetPatchRequest(lifecycle_state="decommissioned"), expected_version,
                       request_id=request_id, source_ip=source_ip)


def create_relationship(tenant_id, actor_id, source_asset_id, payload, *, request_id=None, source_ip=None):
    connection = get_connection()
    relationship_id = "rel_" + uuid.uuid4().hex
    try:
        with transaction(connection):
            source_asset = get_asset(connection, tenant_id, source_asset_id)
            target_asset = get_asset(connection, tenant_id, payload.target_asset_id)
            if not source_asset or not target_asset:
                raise HTTPException(status_code=404, detail="Asset not found")
            if not connection.execute("SELECT 1 FROM asset_relationship_types WHERE code=?", (payload.relationship_type,)).fetchone():
                raise HTTPException(status_code=422, detail="Unknown relationship type")
            connection.execute(
                "INSERT INTO asset_relationships(tenant_id,id,source_asset_id,relationship_type,target_asset_id,source,confidence) VALUES(?,?,?,?,?,?,?)",
                (tenant_id, relationship_id, source_asset_id, payload.relationship_type,
                 payload.target_asset_id, payload.source, payload.confidence),
            )
            result = dict(connection.execute("SELECT * FROM asset_relationships WHERE tenant_id=? AND id=?", (tenant_id, relationship_id)).fetchone())
            record_audit(connection, tenant_id=tenant_id, actor_id=actor_id, action="asset.relationship_created",
                         resource_type="asset_relationship", resource_id=relationship_id,
                         request_id=request_id, source_ip=source_ip, after=result)
        return result
    finally:
        connection.close()


def import_legacy_asset(tenant_id, actor_id, payload, *, request_id=None, source_ip=None):
    from backend.models.asset import AssetCreateRequest, AssetIdentifier
    modern = AssetCreateRequest(
        asset_type=payload.asset_type,
        name=payload.asset_name,
        operating_system=payload.operating_system,
        identifiers=[AssetIdentifier(type="ip", value=str(payload.ip_address))],
    )
    return create_asset(tenant_id, actor_id, modern, request_id=request_id, source_ip=source_ip)
