"""Authorized operator workflow for registering providers and linking identities.

Operators must independently verify provider configuration and identity subjects.
This tool is intentionally separate from HTTP member provisioning.
"""
import argparse
import asyncio
import json
import sqlite3
import uuid

from fastapi import HTTPException

from backend.database.connection import get_connection, transaction
from backend.database.operator_context import OperatorRefused, apply_settings, bind_tenant_context
from backend.identity.auth import _fetch_jwks, validate_provider_configuration


def _authorized(connection, tenant_id, actor_id, *, members=False):
    permission = "members:manage" if members else "roles:manage"
    if getattr(connection, "dialect", None) == "postgresql":
        # Same approved route as the API: active grants via the SECURITY DEFINER lookup.
        return connection.execute(
            "SELECT 1 FROM sentinel_lookup_permissions(?, ?) WHERE permission_code=?",
            (tenant_id, actor_id, permission),
        ).fetchone() is not None
    row = connection.execute(
        """SELECT 1 FROM tenant_memberships m JOIN users u ON u.id=m.user_id AND u.status='active'
           JOIN tenants t ON t.id=m.tenant_id AND t.status='active'
           JOIN membership_role_grants g ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id AND g.revoked_at IS NULL
           JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
           JOIN role_permissions rp ON rp.role_id=r.id AND rp.permission_code=?
           WHERE m.tenant_id=? AND m.user_id=? AND m.status='active' LIMIT 1""",
        (permission, tenant_id, actor_id),
    ).fetchone()
    return row is not None


def _require_authorized(connection, tenant_id, actor_id, *, members=False):
    if not _authorized(connection, tenant_id, actor_id, members=members):
        raise HTTPException(status_code=403, detail="Insufficient tenant administration permission")


def _validate_remote(jwks_url):
    try:
        asyncio.run(_fetch_jwks(jwks_url))
    except Exception as exc:
        raise ValueError("Configured provider JWKS endpoint could not be validated") from exc


def _identity_audit(connection, tenant_id, actor_id, action, *, provider_id=None,
                     identity_id=None, details=None):
    connection.execute(
        """INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,provider_connection_id,
           external_identity_id,action,outcome,details_json) VALUES(?,?,?,?,?,?,'success',?)""",
        ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, provider_id, identity_id,
         action, json.dumps(details, separators=(",", ":"), sort_keys=True) if details else None),
    )


def register_provider(actor_id, tenant_id, name, issuer, jwks_url, audience):
    validate_provider_configuration(issuer, jwks_url, audience)
    connection = get_connection()
    try:
        _require_authorized(connection, tenant_id, actor_id)
    finally:
        connection.close()
    _validate_remote(jwks_url)
    provider_id = "pc_" + uuid.uuid4().hex
    connection = get_connection()
    try:
        with transaction(connection):
            _require_authorized(connection, tenant_id, actor_id)
            connection.execute(
                """INSERT INTO provider_connections(id,tenant_id,name,issuer,jwks_url,audience,
                   status,created_by) VALUES(?,?,?,?,?,?,'pending_approval',?)""",
                (provider_id, tenant_id, name, issuer, jwks_url, audience, actor_id),
            )
            _identity_audit(connection, tenant_id, actor_id, "provider.registered",
                            provider_id=provider_id, details={"status": "pending_approval"})
        return {"id": provider_id, "tenant_id": tenant_id, "status": "pending_approval"}
    finally:
        connection.close()


def approve_provider(actor_id, tenant_id, provider_id):
    connection = get_connection()
    try:
        _require_authorized(connection, tenant_id, actor_id)
        provider = connection.execute(
            "SELECT issuer,jwks_url,audience,config_version,status FROM provider_connections WHERE tenant_id=? AND id=?",
            (tenant_id, provider_id),
        ).fetchone()
        if provider is None:
            raise HTTPException(status_code=404, detail="Provider not found")
        if provider["status"] != "pending_approval":
            raise HTTPException(status_code=409, detail="Provider is not pending approval")
        provider_config = tuple(provider)
    finally:
        connection.close()
    validate_provider_configuration(provider_config[0], provider_config[1], provider_config[2])
    _validate_remote(provider_config[1])

    connection = get_connection()
    try:
        with transaction(connection):
            _require_authorized(connection, tenant_id, actor_id)
            current = connection.execute(
                "SELECT issuer,jwks_url,audience,config_version,status FROM provider_connections WHERE tenant_id=? AND id=?",
                (tenant_id, provider_id),
            ).fetchone()
            if current is None or tuple(current) != provider_config:
                raise HTTPException(status_code=409, detail="Provider configuration changed during approval")
            connection.execute(
                """UPDATE provider_connections SET status='active',approved_by=?,approved_at=CURRENT_TIMESTAMP,
                   updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND id=? AND status='pending_approval'""",
                (actor_id, tenant_id, provider_id),
            )
            _identity_audit(connection, tenant_id, actor_id, "provider.activated", provider_id=provider_id,
                            details={"config_version": provider_config[3]})
        return {"id": provider_id, "tenant_id": tenant_id, "status": "active"}
    finally:
        connection.close()


def expand_bootstrap_provider(actor_id, tenant_id, provider_id):
    connection = get_connection()
    try:
        _require_authorized(connection, tenant_id, actor_id)
        provider = connection.execute(
            "SELECT issuer,jwks_url,audience,config_version,status,bootstrap_subject FROM provider_connections WHERE tenant_id=? AND id=?",
            (tenant_id, provider_id),
        ).fetchone()
        if provider is None:
            raise HTTPException(status_code=404, detail="Provider not found")
        if provider["status"] != "active" or provider["bootstrap_subject"] is None:
            raise HTTPException(status_code=409, detail="Provider has no active bootstrap restriction")
        provider_config = tuple(provider)
    finally:
        connection.close()
    validate_provider_configuration(provider_config[0], provider_config[1], provider_config[2])
    _validate_remote(provider_config[1])
    connection = get_connection()
    try:
        with transaction(connection):
            _require_authorized(connection, tenant_id, actor_id)
            current = connection.execute(
                "SELECT config_version,status,bootstrap_subject FROM provider_connections WHERE tenant_id=? AND id=?",
                (tenant_id, provider_id),
            ).fetchone()
            if current is None or tuple(current) != (provider_config[3], provider_config[4], provider_config[5]):
                raise HTTPException(status_code=409, detail="Provider changed during approval")
            connection.execute("UPDATE provider_connections SET status='suspended' WHERE tenant_id=? AND id=?", (tenant_id, provider_id))
            connection.execute(
                """UPDATE provider_connections SET bootstrap_subject=NULL,config_version=config_version+1,
                   status='active',approved_by=?,approved_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP
                   WHERE tenant_id=? AND id=? AND status='suspended'""",
                (actor_id, tenant_id, provider_id),
            )
            _identity_audit(connection, tenant_id, actor_id, "provider.scope_expanded", provider_id=provider_id,
                            details={"previous_config_version": provider_config[3]})
        return {"id": provider_id, "tenant_id": tenant_id, "status": "active", "scope": "tenant"}
    finally:
        connection.close()


def link_identity(actor_id, tenant_id, provider_id, subject, *, email=None, display_name=None, role=None):
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 500:
        raise ValueError("A valid verified subject is required")
    connection = get_connection()
    try:
        with transaction(connection):
            _require_authorized(connection, tenant_id, actor_id, members=True)
            _require_authorized(connection, tenant_id, actor_id)
            provider = connection.execute(
                "SELECT issuer,jwks_url,audience,status,bootstrap_subject FROM provider_connections WHERE tenant_id=? AND id=?",
                (tenant_id, provider_id),
            ).fetchone()
            if provider is None or provider["status"] != "active":
                raise HTTPException(status_code=422, detail="Active tenant provider is required")
            validate_provider_configuration(provider["issuer"], provider["jwks_url"], provider["audience"])
            if provider["bootstrap_subject"] not in (None, subject):
                raise HTTPException(status_code=409, detail="Provider is restricted to its bootstrap subject")
            existing_identity = connection.execute(
                "SELECT id FROM external_identities WHERE tenant_id=? AND provider_connection_id=? AND subject=?",
                (tenant_id, provider_id, subject),
            ).fetchone()
            if existing_identity:
                raise HTTPException(status_code=409, detail="Identity is already linked for this provider")
            user = connection.execute("SELECT id,status FROM users WHERE issuer=? AND subject=?", (provider["issuer"], subject)).fetchone()
            if user and user["status"] != "active":
                raise HTTPException(status_code=409, detail="Selected user is disabled")
            user_id = user["id"] if user else "usr_" + uuid.uuid4().hex
            membership = connection.execute("SELECT status FROM tenant_memberships WHERE tenant_id=? AND user_id=?",
                                            (tenant_id, user_id)).fetchone()
            if membership and membership["status"] != "active":
                raise HTTPException(status_code=409, detail="Selected membership is inactive")
            if user is None:
                connection.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES(?,?,?,?,?,'active')",
                                   (user_id, provider["issuer"], subject, email, display_name))
            elif email is not None or display_name is not None:
                connection.execute("UPDATE users SET email=COALESCE(?,email),display_name=COALESCE(?,display_name) WHERE id=?",
                                   (email, display_name, user_id))
            if membership is None:
                connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')",
                                   (tenant_id, user_id))
            identity_id = "ei_" + uuid.uuid4().hex
            connection.execute(
                """INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,
                   link_method,status,linked_by) VALUES(?,?,?,?,?,'admin_recovery','active',?)""",
                (identity_id, tenant_id, provider_id, subject, user_id, actor_id),
            )
            _identity_audit(connection, tenant_id, actor_id, "identity.linked", provider_id=provider_id,
                            identity_id=identity_id, details={"link_method": "admin_recovery"})
            if role is not None:
                role_row = connection.execute("SELECT id FROM roles WHERE tenant_id=? AND name=?", (tenant_id, role)).fetchone()
                if role_row is None:
                    raise HTTPException(status_code=422, detail="Unknown role")
                connection.execute(
                    """INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by)
                       VALUES(?,?,?,?,'administrator',?,?)""",
                    ("mrg_" + uuid.uuid4().hex, tenant_id, user_id, role_row["id"],
                     "provider-setup:" + uuid.uuid4().hex, actor_id),
                )
                _identity_audit(connection, tenant_id, actor_id, "role.granted", provider_id=provider_id,
                                identity_id=identity_id, details={"role": role})
        return {"user_id": user_id, "external_identity_id": identity_id, "status": "active", "role": role}
    finally:
        connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", action="append", default=[],
                        help="load KEY=VALUE settings without a shell (repeatable, e.g. .env and identity-local.env)")
    parser.add_argument("--database-dsn-file",
                        help="use this login instead (identity linking needs sentinel_owner: the app role cannot create users)")
    commands = parser.add_subparsers(dest="command", required=True)
    register = commands.add_parser("register", help="Register a validated provider in pending state")
    register.add_argument("--actor", required=True)
    register.add_argument("--tenant", required=True)
    register.add_argument("--name", required=True)
    register.add_argument("--issuer", required=True)
    register.add_argument("--jwks-url", required=True)
    register.add_argument("--audience", required=True)
    approve = commands.add_parser("approve", help="Approve a pending provider after revalidation")
    approve.add_argument("--actor", required=True)
    approve.add_argument("--tenant", required=True)
    approve.add_argument("--provider", required=True)
    expand = commands.add_parser("expand-bootstrap-scope", help="Remove a first-admin subject restriction")
    expand.add_argument("--actor", required=True)
    expand.add_argument("--tenant", required=True)
    expand.add_argument("--provider", required=True)
    link = commands.add_parser("link-identity", help="Link an independently verified IdP subject")
    link.add_argument("--actor", required=True)
    link.add_argument("--tenant", required=True)
    link.add_argument("--provider", required=True)
    link.add_argument("--subject", required=True)
    link.add_argument("--email")
    link.add_argument("--display-name")
    link.add_argument("--role", help="grant this tenant role to the linked user (e.g. tenant_admin, security_analyst)")
    args = parser.parse_args(argv)
    try:
        apply_settings(args.env_file, args.database_dsn_file)
        needed = ["members:manage", "roles:manage"] if args.command == "link-identity" else ["roles:manage"]
        bind_tenant_context(args.tenant, args.actor, needed)
    except (OSError, ValueError, OperatorRefused) as exc:
        parser.error(f"operator context refused: {exc}")
    try:
        if args.command == "register":
            result = register_provider(args.actor, args.tenant, args.name, args.issuer, args.jwks_url, args.audience)
        elif args.command == "approve":
            result = approve_provider(args.actor, args.tenant, args.provider)
        elif args.command == "expand-bootstrap-scope":
            result = expand_bootstrap_provider(args.actor, args.tenant, args.provider)
        else:
            result = link_identity(args.actor, args.tenant, args.provider, args.subject,
                                   email=args.email, display_name=args.display_name, role=args.role)
    except (ValueError, HTTPException) as exc:
        parser.error(str(exc))
    except sqlite3.Error:
        parser.error("Provider setup transaction rolled back; consult the identity audit record")
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
