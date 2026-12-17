import json
import uuid

from fastapi import HTTPException

from backend.audit.service import record_audit
from backend.database.connection import get_connection, transaction
from backend.identity.auth import validate_provider_configuration


def _has_permission(connection, tenant_id, actor_id, permission):
    return connection.execute(
        """SELECT 1 FROM tenant_memberships m JOIN users u ON u.id=m.user_id AND u.status='active'
           JOIN tenants t ON t.id=m.tenant_id AND t.status='active'
           JOIN membership_role_grants g ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id AND g.revoked_at IS NULL
           JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
           JOIN role_permissions rp ON rp.role_id=r.id AND rp.permission_code=?
           WHERE m.tenant_id=? AND m.user_id=? AND m.status='active' LIMIT 1""",
        (permission, tenant_id, actor_id),
    ).fetchone() is not None


def create_tenant(principal, name, *, request_id=None, source_ip=None):
    connection = get_connection()
    tenant_id = "ten_" + uuid.uuid4().hex
    try:
        with transaction(connection):
            if not _has_permission(connection, principal.tenant_id, principal.user_id, "tenant:manage"):
                raise HTTPException(status_code=403, detail="Insufficient permission to create a tenant")
            source = connection.execute(
                """SELECT p.* FROM provider_connections p
                   JOIN external_identities e ON e.tenant_id=p.tenant_id AND e.provider_connection_id=p.id
                   JOIN tenant_memberships m ON m.tenant_id=e.tenant_id AND m.user_id=e.user_id AND m.status='active'
                   JOIN users u ON u.id=e.user_id AND u.status='active'
                   JOIN tenants t ON t.id=m.tenant_id AND t.status='active'
                   WHERE p.id=? AND p.tenant_id=? AND p.status='active' AND p.issuer=?
                     AND e.id=? AND e.user_id=? AND e.subject=? AND e.status='active'
                     AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=e.subject)""",
                (principal.provider_connection_id, principal.tenant_id, principal.issuer,
                 principal.external_identity_id, principal.user_id, principal.subject),
            ).fetchone()
            if source is None:
                raise HTTPException(status_code=403, detail="Authenticated identity is not eligible to create a tenant")
            try:
                validate_provider_configuration(source["issuer"], source["jwks_url"], source["audience"])
            except ValueError as exc:
                raise HTTPException(status_code=409, detail="Authenticated provider configuration is invalid") from exc
            actor_id = principal.user_id
            connection.execute("INSERT INTO tenants(id,name,status) VALUES(?,?,'active')", (tenant_id, name))
            for row in connection.execute("SELECT name,id FROM roles WHERE tenant_id='tenant_default'").fetchall():
                role_id = f"{tenant_id}_{row['name']}"
                connection.execute("INSERT INTO roles(id,tenant_id,name) VALUES(?,?,?)", (role_id, tenant_id, row["name"]))
                connection.execute("INSERT INTO role_permissions(role_id,permission_code) SELECT ?,permission_code FROM role_permissions WHERE role_id=?", (role_id, row["id"]))
            connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')", (tenant_id, actor_id))
            provider_id = "pc_" + uuid.uuid4().hex
            connection.execute(
                """INSERT INTO provider_connections(id,tenant_id,name,issuer,client_id,metadata_url,jwks_url,
                   audience,bootstrap_subject,status,config_version,approved_by,approved_at,created_by)
                   VALUES(?,?,?,?,?,?,?,?,?,'active',?,?,CURRENT_TIMESTAMP,?)""",
                (provider_id, tenant_id, source["name"], source["issuer"], source["client_id"],
                 source["metadata_url"], source["jwks_url"], source["audience"],
                 source["bootstrap_subject"], source["config_version"], actor_id, actor_id),
            )
            identity_id = "ei_" + uuid.uuid4().hex
            connection.execute(
                """INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,
                   linked_by,link_method,status) VALUES(?,?,?,?,?,?,'verified_flow','active')""",
                (identity_id, tenant_id, provider_id, principal.subject, actor_id, actor_id),
            )
            admin_role = connection.execute("SELECT id FROM roles WHERE tenant_id=? AND name='tenant_admin'", (tenant_id,)).fetchone()
            if not admin_role:
                raise RuntimeError("Tenant admin role seed is missing")
            grant_id = "mrg_" + uuid.uuid4().hex
            connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES(?,?,?,?,'administrator',?,?)",
                               (grant_id, tenant_id, actor_id, admin_role["id"], "tenant-create:" + tenant_id, actor_id))
            connection.execute(
                """INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,provider_connection_id,
                   external_identity_id,action,outcome,request_id,source_ip,details_json)
                   VALUES(?,?,?,?,?,'provider.activated','success',?,?,?)""",
                ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, provider_id, identity_id,
                 request_id, source_ip, '{"source":"verified_tenant_onboarding"}'),
            )
            connection.execute(
                """INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,provider_connection_id,
                   external_identity_id,action,outcome,request_id,source_ip,details_json)
                   VALUES(?,?,?,?,?,'identity.linked','success',?,?,?)""",
                ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, provider_id, identity_id,
                 request_id, source_ip, '{"link_method":"verified_flow"}'),
            )
            connection.execute(
                """INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,provider_connection_id,
                   external_identity_id,action,outcome,request_id,source_ip,details_json)
                   VALUES(?,?,?,?,?,'administrator.granted','success',?,?,?)""",
                ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, provider_id, identity_id,
                 request_id, source_ip, '{"source_kind":"administrator"}'),
            )
            record_audit(connection, tenant_id=tenant_id, actor_id=actor_id, action="tenant.created",
                         resource_type="tenant", resource_id=tenant_id, request_id=request_id,
                         source_ip=source_ip, after={"id": tenant_id, "name": name})
        return {"id": tenant_id, "name": name, "status": "active"}
    except Exception:
        # A user may create a tenant only once already provisioned in the system.
        raise
    finally:
        connection.close()


def list_tenants(user_id):
    connection = get_connection()
    try:
        return [dict(row) for row in connection.execute(
            """SELECT t.id,t.name,t.status FROM tenants t
               JOIN tenant_memberships m ON m.tenant_id=t.id
               WHERE m.user_id=? AND m.status='active' ORDER BY t.name""", (user_id,)
        ).fetchall()]
    finally:
        connection.close()


def add_member(actor_id, tenant_id, *, provider_connection_id, subject, email, display_name, role_name,
               request_id=None, source_ip=None):
    connection = get_connection()
    try:
        with transaction(connection):
            if not (_has_permission(connection, tenant_id, actor_id, "members:manage")
                    and _has_permission(connection, tenant_id, actor_id, "roles:manage")):
                raise HTTPException(status_code=403, detail="Insufficient permission to provision members and roles")
            provider = connection.execute("SELECT id FROM provider_connections WHERE id=? AND tenant_id=? AND status='active'",
                                          (provider_connection_id, tenant_id)).fetchone()
            if not provider:
                raise HTTPException(status_code=422, detail="An active tenant identity provider is required")
            identity = connection.execute(
                """SELECT e.id,e.user_id,e.status identity_status,u.status user_status,m.status membership_status
                   FROM external_identities e JOIN users u ON u.id=e.user_id
                   LEFT JOIN tenant_memberships m ON m.tenant_id=e.tenant_id AND m.user_id=e.user_id
                   WHERE e.tenant_id=? AND e.provider_connection_id=? AND e.subject=?""",
                (tenant_id, provider_connection_id, subject),
            ).fetchone()
            if not identity:
                raise HTTPException(status_code=422, detail="No explicitly linked identity exists for this provider")
            if identity["identity_status"] != "active" or identity["user_status"] != "active":
                raise HTTPException(status_code=409, detail="Identity is not active")
            user_id = identity["user_id"]
            if identity["membership_status"] is not None and identity["membership_status"] != "active":
                raise HTTPException(status_code=409, detail="Membership is not active")
            if identity["membership_status"] is None:
                connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')", (tenant_id, user_id))
            if email is not None or display_name is not None:
                connection.execute("UPDATE users SET email=COALESCE(?,email),display_name=COALESCE(?,display_name) WHERE id=?",
                                   (email, display_name, user_id))
            role = connection.execute("SELECT id FROM roles WHERE tenant_id=? AND name=?", (tenant_id, role_name)).fetchone()
            if not role:
                raise HTTPException(status_code=422, detail="Unknown role")
            grant_source = "member-api:" + uuid.uuid4().hex
            connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES(?,?,?,?,'administrator',?,?)",
                               ("mrg_" + uuid.uuid4().hex, tenant_id, user_id, role["id"], grant_source, actor_id))
            connection.execute("INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,provider_connection_id,external_identity_id,action,outcome,request_id,source_ip) VALUES(?,?,?,?,?,'membership.provisioned','success',?,?)",
                               ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, provider_connection_id, identity["id"], request_id, source_ip))
            record_audit(connection, tenant_id=tenant_id, actor_id=actor_id, action="membership.created",
                         resource_type="user", resource_id=user_id, request_id=request_id,
                         source_ip=source_ip, after={"provider_connection_id": provider_connection_id, "role": role_name})
        return {"user_id": user_id, "email": email, "display_name": display_name, "role": role_name, "status": "active"}
    finally:
        connection.close()


def revoke_role_grant(actor_id, tenant_id, grant_id, reason, *, request_id=None, source_ip=None):
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise HTTPException(status_code=422, detail="A revocation reason of at most 500 characters is required")
    connection = get_connection()
    try:
        with transaction(connection):
            if not _has_permission(connection, tenant_id, actor_id, "roles:manage"):
                raise HTTPException(status_code=403, detail="Insufficient permission to revoke grants")
            grant = connection.execute(
                """SELECT g.id,g.user_id,g.role_id,g.source_kind,g.source_key,g.revoked_at,r.name role_name
                   FROM membership_role_grants g JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                   WHERE g.tenant_id=? AND g.id=?""", (tenant_id, grant_id),
            ).fetchone()
            if grant is None:
                raise HTTPException(status_code=404, detail="Grant not found")
            if grant["revoked_at"] is not None:
                raise HTTPException(status_code=409, detail="Grant is already revoked")
            if grant["role_name"] == "tenant_admin":
                candidates = connection.execute(
                    """SELECT DISTINCT m.user_id,p.issuer,p.jwks_url,p.audience FROM tenant_memberships m
                       JOIN users u ON u.id=m.user_id AND u.status='active'
                       JOIN tenants t ON t.id=m.tenant_id AND t.status='active'
                       JOIN membership_role_grants g ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id
                         AND g.revoked_at IS NULL AND g.id<>?
                       JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id AND r.name='tenant_admin'
                       JOIN external_identities e ON e.tenant_id=m.tenant_id AND e.user_id=m.user_id AND e.status='active'
                       JOIN provider_connections p ON p.tenant_id=e.tenant_id AND p.id=e.provider_connection_id
                       WHERE m.tenant_id=? AND m.status='active' AND p.status='active'
                         AND p.jwks_url IS NOT NULL AND trim(p.jwks_url)<>''
                         AND p.audience IS NOT NULL AND trim(p.audience)<>''
                         AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=e.subject)""",
                    (grant_id, tenant_id),
                ).fetchall()
                eligible_users = set()
                for candidate in candidates:
                    try:
                        validate_provider_configuration(
                            candidate["issuer"], candidate["jwks_url"], candidate["audience"]
                        )
                    except ValueError:
                        continue
                    eligible_users.add(candidate["user_id"])
                remaining = len(eligible_users)
                if remaining == 0:
                    raise HTTPException(status_code=409, detail="Cannot revoke the final eligible administrator grant")
            connection.execute(
                """UPDATE membership_role_grants SET revoked_at=CURRENT_TIMESTAMP,revoked_by=?,revoke_reason=?
                   WHERE tenant_id=? AND id=? AND revoked_at IS NULL""",
                (actor_id, reason.strip(), tenant_id, grant_id),
            )
            revoked_at = connection.execute(
                "SELECT revoked_at FROM membership_role_grants WHERE tenant_id=? AND id=?", (tenant_id, grant_id)
            ).fetchone()[0]
            details = json.dumps({"grant_id": grant_id, "source_kind": grant["source_kind"],
                                  "source_key": grant["source_key"], "reason": reason.strip()},
                                 separators=(",", ":"), sort_keys=True)
            connection.execute(
                """INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,action,outcome,
                   request_id,source_ip,details_json) VALUES(?,?,?,'role_grant.revoked','success',?,?,?)""",
                ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, request_id, source_ip, details),
            )
        return {"grant_id": grant_id, "tenant_id": tenant_id, "revoked_at": revoked_at,
                "source_kind": grant["source_kind"], "reason": reason.strip()}
    finally:
        connection.close()


def list_members(tenant_id):
    connection = get_connection()
    try:
        return [dict(row) for row in connection.execute(
            """SELECT u.id AS user_id,u.issuer,u.subject,u.email,u.display_name,m.status,
                      GROUP_CONCAT(DISTINCT r.name) AS roles
               FROM tenant_memberships m JOIN users u ON u.id=m.user_id
               LEFT JOIN membership_role_grants g ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id AND g.revoked_at IS NULL
               LEFT JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
               WHERE m.tenant_id=?
               GROUP BY u.id,u.issuer,u.subject,u.email,u.display_name,m.status
               ORDER BY u.email""", (tenant_id,)
        ).fetchall()]
    finally:
        connection.close()
