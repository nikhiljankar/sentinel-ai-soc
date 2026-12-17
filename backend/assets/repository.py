from backend.database.connection import get_connection


def list_assets(tenant_id, *, asset_type=None, lifecycle_state=None, criticality=None, search=None, limit=50, offset=0):
    connection = get_connection()
    try:
        clauses = ["tenant_id=?"]
        values = [tenant_id]
        for column, value in (("asset_type", asset_type), ("lifecycle_state", lifecycle_state), ("criticality", criticality)):
            if value is not None:
                clauses.append(f"{column}=?")
                values.append(value)
        if search:
            clauses.append("(name LIKE ? OR hostname LIKE ?)")
            values.extend([f"%{search}%", f"%{search}%"])
        rows = connection.execute(
            "SELECT * FROM assets WHERE " + " AND ".join(clauses) + " ORDER BY id LIMIT ? OFFSET ?",
            (*values, limit, offset),
        ).fetchall()
        return [asset_dict(connection, dict(row)) for row in rows]
    finally:
        connection.close()


def get_asset(connection, tenant_id, asset_id):
    row = connection.execute("SELECT * FROM assets WHERE tenant_id=? AND id=?", (tenant_id, asset_id)).fetchone()
    return asset_dict(connection, dict(row)) if row else None


def asset_dict(connection, row):
    tenant_id, asset_id = row["tenant_id"], row["id"]
    row["identifiers"] = [dict(item) for item in connection.execute(
        "SELECT identifier_type AS type,identifier_value AS value,source FROM asset_identifiers WHERE tenant_id=? AND asset_id=? ORDER BY identifier_type,identifier_value",
        (tenant_id, asset_id),
    ).fetchall()]
    row["tags"] = [item[0] for item in connection.execute(
        "SELECT tag FROM asset_tags WHERE tenant_id=? AND asset_id=? ORDER BY tag",
        (tenant_id, asset_id),
    ).fetchall()]
    return row


def list_asset_relationships(tenant_id, asset_id):
    connection = get_connection()
    try:
        if not connection.execute("SELECT 1 FROM assets WHERE tenant_id=? AND id=?", (tenant_id, asset_id)).fetchone():
            return None
        rows = connection.execute(
            """SELECT * FROM asset_relationships WHERE tenant_id=?
               AND (source_asset_id=? OR target_asset_id=?) ORDER BY created_at,id""",
            (tenant_id, asset_id, asset_id),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def list_audit_events(tenant_id, *, limit=100, offset=0):
    connection = get_connection()
    try:
        return [dict(row) for row in connection.execute(
            "SELECT * FROM audit_events WHERE tenant_id=? ORDER BY occurred_at DESC,id LIMIT ? OFFSET ?",
            (tenant_id, limit, offset),
        ).fetchall()]
    finally:
        connection.close()


def list_legacy_assets(tenant_id):
    connection = get_connection()
    try:
        rows = connection.execute(
            """SELECT a.legacy_id AS id,a.name AS asset_name,i.identifier_value AS ip_address,
                      a.asset_type,a.operating_system,a.created_at
               FROM assets a LEFT JOIN asset_identifiers i
                 ON i.tenant_id=a.tenant_id AND i.asset_id=a.id AND i.identifier_type='ip'
               WHERE a.tenant_id=? ORDER BY COALESCE(a.legacy_id,2147483647),a.id""",
            (tenant_id,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()
