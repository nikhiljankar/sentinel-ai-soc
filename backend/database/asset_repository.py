"""Legacy-compatible repository helpers. Tenant scope is mandatory."""

from backend.database.connection import get_connection


def save_asset(asset, tenant_id, actor_id):
    from backend.assets.service import import_legacy_asset
    created = import_legacy_asset(tenant_id, actor_id, asset)
    return created["legacy_id"]


def fetch_all_assets(tenant_id):
    connection = get_connection()
    try:
        rows = connection.execute(
            "SELECT * FROM assets WHERE tenant_id=? ORDER BY id", (tenant_id,)
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()
