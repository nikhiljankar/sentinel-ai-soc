"""Guarded first-administrator bootstrap and narrowly scoped migration recovery.

The operator must verify the subject with the trusted IdP before running this
command. It never executes migrations. Pending-provider recovery is restricted
to the explicitly selected subject until an authorized provider setup workflow
removes that restriction.
"""
import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import sqlite3
import time
import uuid

from backend.database.connection import get_connection
from backend.identity.auth import _fetch_jwks, validate_provider_configuration

logger = logging.getLogger(__name__)
_RECOVERY_OPERATION = "emergency_admin_recovery"


def _verify_recovery_authorization(path, *, tenant_id, provider_id, issuer, subject,
                                  jwks_url, audience):
    """Verify an operator-signed, short-lived approval bound to one exact target."""
    public_key_path = os.environ.get("SENTINEL_RECOVERY_PUBLIC_KEY_FILE")
    if not public_key_path:
        raise ValueError("Emergency recovery authorization is not configured")
    try:
        if os.path.getsize(path) > 16384:
            raise ValueError("Recovery authorization file is too large")
        with open(path, "rb") as authorization_file:
            envelope = json.loads(authorization_file.read(16385))
        payload, signature_text = envelope["payload"], envelope["signature"]
        required = {"operation", "tenant_id", "provider_id", "issuer", "subject",
                    "jwks_url", "audience", "expires_at", "nonce", "reference"}
        if set(payload) != required:
            raise ValueError("Recovery authorization fields are invalid")
        if (payload["operation"] != _RECOVERY_OPERATION or payload["tenant_id"] != tenant_id
                or payload["provider_id"] != provider_id or payload["issuer"] != issuer
                or payload["subject"] != subject or payload["jwks_url"] != jwks_url
                or payload["audience"] != audience):
            raise ValueError("Recovery authorization does not match the requested target")
        if (not isinstance(payload["expires_at"], int) or payload["expires_at"] <= int(time.time())
                or payload["expires_at"] > int(time.time()) + 900):
            raise ValueError("Recovery authorization is expired or outside its validity window")
        if (not isinstance(payload["nonce"], str) or len(payload["nonce"]) < 16
                or len(payload["nonce"]) > 200 or not isinstance(payload["reference"], str)
                or not payload["reference"].strip() or len(payload["reference"]) > 200):
            raise ValueError("Recovery authorization nonce or reference is invalid")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
            load_pem_public_key,
        )
        with open(public_key_path, "rb") as public_key_file:
            public_key = load_pem_public_key(public_key_file.read())
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("Recovery authorization key must be Ed25519")
        signed_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        public_key.verify(base64.b64decode(signature_text, validate=True), signed_bytes)
        fingerprint = hashlib.sha256(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
        return {**payload, "operator_key_fingerprint": fingerprint}
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Recovery authorization is invalid") from exc


def _audit(connection, tenant_id, action, outcome, *, actor_id=None, provider_id=None,
           identity_id=None, request_id=None, source_ip=None, details=None):
    connection.execute(
        """INSERT INTO identity_audit_events(id,tenant_id,actor_user_id,provider_connection_id,
           external_identity_id,action,outcome,request_id,source_ip,details_json)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        ("iae_" + uuid.uuid4().hex, tenant_id, actor_id, provider_id, identity_id,
         action, outcome, request_id, source_ip,
         json.dumps(details, separators=(",", ":"), sort_keys=True) if details else None),
    )


def _eligible_admin_exists(connection, tenant_id):
    rows = connection.execute(
        """SELECT p.issuer,p.jwks_url,p.audience FROM tenant_memberships m
           JOIN users u ON u.id=m.user_id AND u.status='active'
           JOIN tenants t ON t.id=m.tenant_id AND t.status='active'
           JOIN membership_role_grants g ON g.tenant_id=m.tenant_id AND g.user_id=m.user_id AND g.revoked_at IS NULL
           JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id AND r.name='tenant_admin'
           JOIN external_identities e ON e.tenant_id=m.tenant_id AND e.user_id=m.user_id AND e.status='active'
           JOIN provider_connections p ON p.tenant_id=e.tenant_id AND p.id=e.provider_connection_id
           WHERE m.tenant_id=? AND m.status='active' AND p.status='active'
             AND p.jwks_url IS NOT NULL AND trim(p.jwks_url)<>''
             AND p.audience IS NOT NULL AND trim(p.audience)<>''
             AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=e.subject)""",
        (tenant_id,),
    ).fetchall()
    for row in rows:
        try:
            validate_provider_configuration(row["issuer"], row["jwks_url"], row["audience"])
            return True
        except ValueError:
            continue
    return False


def bootstrap(tenant_id, issuer, subject, *, jwks_url=None, audience=None,
              email=None, display_name=None, request_id=None, source_ip=None):
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("Tenant is required")
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("Issuer is required")
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 500:
        raise ValueError("A valid non-empty subject is required")
    connection = get_connection()
    event_tenant = None
    try:
        connection.execute("BEGIN IMMEDIATE")
        tenant = connection.execute("SELECT id,status FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if tenant is None or tenant["status"] != "active":
            raise ValueError("Selected active tenant was not found")
        event_tenant = tenant_id
        if _eligible_admin_exists(connection, tenant_id):
            raise ValueError("An eligible tenant administrator already exists")

        provider = connection.execute(
            "SELECT * FROM provider_connections WHERE tenant_id=? AND issuer=?",
            (tenant_id, issuer),
        ).fetchone()
        provider_is_new = provider is None
        if provider_is_new:
            provider = {"id": "pc_" + uuid.uuid4().hex, "status": "pending_approval",
                        "jwks_url": None, "audience": None, "bootstrap_subject": None}
        if provider["status"] not in ("pending_approval", "active"):
            raise ValueError("Selected provider is suspended or retired")
        if provider["bootstrap_subject"] not in (None, subject):
            raise ValueError("Provider is restricted to a different recovery subject")
        effective_jwks = jwks_url if jwks_url is not None else provider["jwks_url"]
        effective_audience = audience if audience is not None else provider["audience"]
        validate_provider_configuration(issuer, effective_jwks, effective_audience)
        if provider["status"] == "active" and (
            effective_jwks != provider["jwks_url"] or effective_audience != provider["audience"]
        ):
            raise ValueError("Active provider configuration cannot be changed by bootstrap")
        if provider["status"] == "pending_approval":
            try:
                asyncio.run(_fetch_jwks(effective_jwks))
            except Exception as exc:
                raise ValueError("Selected provider JWKS endpoint could not be validated") from exc

        identity = connection.execute(
            """SELECT e.id,e.user_id,e.status,e.link_method,u.status user_status,m.status membership_status
               FROM external_identities e JOIN users u ON u.id=e.user_id
               JOIN tenant_memberships m ON m.tenant_id=e.tenant_id AND m.user_id=e.user_id
               WHERE e.tenant_id=? AND e.provider_connection_id=? AND e.subject=?""",
            (tenant_id, provider["id"], subject),
        ).fetchone()
        if identity and identity["status"] != "active":
            raise ValueError("Selected external identity is disabled")
        if identity and identity["link_method"] not in ("migration", "verified_flow", "admin_recovery"):
            raise ValueError("Selected external identity is not eligible for recovery")
        if identity and identity["user_status"] != "active":
            raise ValueError("Selected user is disabled")
        if identity and identity["membership_status"] != "active":
            raise ValueError("Selected tenant membership is inactive")

        if identity is None:
            user = connection.execute("SELECT id,status FROM users WHERE issuer=? AND subject=?", (issuer, subject)).fetchone()
            if user and user["status"] != "active":
                raise ValueError("Selected user is disabled")
            user_id = user["id"] if user else "usr_" + uuid.uuid4().hex
            membership = connection.execute("SELECT status FROM tenant_memberships WHERE tenant_id=? AND user_id=?",
                                            (tenant_id, user_id)).fetchone()
            if membership and membership["status"] != "active":
                raise ValueError("Selected tenant membership is inactive")
            if user is None:
                connection.execute(
                    "INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES(?,?,?,?,?,'active')",
                    (user_id, issuer, subject, email, display_name),
                )
            if membership is None:
                connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES(?,?,'active')",
                                   (tenant_id, user_id))
            if provider_is_new:
                connection.execute(
                    """INSERT INTO provider_connections(id,tenant_id,name,issuer,jwks_url,audience,status)
                       VALUES(?,?,?,?,?,?,'pending_approval')""",
                    (provider["id"], tenant_id, "Initial administrator provider", issuer,
                     effective_jwks, effective_audience),
                )
            identity_id = "ei_" + uuid.uuid4().hex
            connection.execute(
                """INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,
                   link_method,status,linked_by) VALUES(?,?,?,?,?,'admin_recovery','active',?)""",
                (identity_id, tenant_id, provider["id"], subject, user_id, user_id),
            )
            _audit(connection, tenant_id, "identity.linked", "success", actor_id=user_id,
                   provider_id=provider["id"], identity_id=identity_id, request_id=request_id,
                   source_ip=source_ip, details={"link_method": "admin_recovery"})
        else:
            user_id, identity_id = identity["user_id"], identity["id"]

        if provider["status"] == "pending_approval":
            # Activation is restricted to this exact IdP subject. It does not
            # make migrated or unrelated identities usable as a side effect.
            connection.execute(
                """UPDATE provider_connections SET jwks_url=?,audience=?,bootstrap_subject=?,
                   config_version=config_version+1,status='active',approved_by=?,
                   approved_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP
                   WHERE id=? AND tenant_id=? AND status='pending_approval'""",
                (effective_jwks, effective_audience, subject, user_id, provider["id"], tenant_id),
            )
            _audit(connection, tenant_id, "provider.activated", "success", actor_id=user_id,
                   provider_id=provider["id"], identity_id=identity_id, request_id=request_id,
                   source_ip=source_ip, details={"subject_scoped": True})

        role = connection.execute("SELECT id FROM roles WHERE tenant_id=? AND name='tenant_admin'", (tenant_id,)).fetchone()
        if role is None:
            raise ValueError("Tenant administrator role is missing")
        source_key = "bootstrap:" + tenant_id + ":" + uuid.uuid5(
            uuid.NAMESPACE_URL, tenant_id + "\0" + issuer + "\0" + subject
        ).hex
        existing_bootstrap_grant = connection.execute(
            """SELECT 1 FROM membership_role_grants WHERE tenant_id=? AND user_id=? AND role_id=?
               AND source_kind='administrator' AND source_key=?""",
            (tenant_id, user_id, role["id"], source_key),
        ).fetchone()
        if not existing_bootstrap_grant:
            connection.execute(
                """INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by)
                   VALUES(?,?,?,?,'administrator',?,?)""",
                ("mrg_" + uuid.uuid4().hex, tenant_id, user_id, role["id"], source_key, user_id),
            )
            _audit(connection, tenant_id, "administrator.granted", "success", actor_id=user_id,
                   provider_id=provider["id"], identity_id=identity_id, request_id=request_id,
                   source_ip=source_ip, details={"source_kind": "administrator", "source_key": source_key})
        _audit(connection, tenant_id, "bootstrap.recovery_completed", "success", actor_id=user_id,
               provider_id=provider["id"], identity_id=identity_id, request_id=request_id,
               source_ip=source_ip,
               details={"identity_link_method": identity["link_method"] if identity else "admin_recovery",
                        "provider_activated": provider["status"] == "pending_approval",
                        "administrator_grant_created": not bool(existing_bootstrap_grant),
                        "grant_source_kind": "administrator", "grant_source_key": source_key})
        connection.commit()
        return user_id
    except Exception:
        connection.rollback()
        if event_tenant:
            try:
                _audit(connection, event_tenant, "bootstrap.recovery_denied", "failure",
                       request_id=request_id, source_ip=source_ip, details={"category": "precondition_or_write_failure"})
                connection.commit()
            except Exception:
                connection.rollback()
        raise
    finally:
        connection.close()


def emergency_recover(tenant_id, provider_id, issuer, subject, *, jwks_url, audience,
                      authorization_file, request_id=None, source_ip=None):
    """Recover one existing active identity using a signed out-of-band approval.

    This path never authenticates against, or fetches from, the IdP. It cannot
    create identities or reactivate disabled accounts. A pending provider can
    be activated only for the exact approved subject; normal JWT/JWKS checks
    remain mandatory for subsequent sign-in.
    """
    for name, value in (("tenant", tenant_id), ("provider", provider_id),
                        ("issuer", issuer), ("subject", subject)):
        if not isinstance(value, str) or not value.strip() or len(value) > 1000:
            raise ValueError(f"A valid explicit {name} is required")
    try:
        approval = _verify_recovery_authorization(
            authorization_file, tenant_id=tenant_id, provider_id=provider_id,
            issuer=issuer, subject=subject, jwks_url=jwks_url, audience=audience,
        )
        validate_provider_configuration(issuer, jwks_url, audience)
    except Exception as exc:
        logger.warning("Emergency administrator recovery authorization denied (category=%s)",
                       type(exc).__name__)
        raise
    connection = get_connection()
    audited_provider_id = None
    audited_identity_id = None
    try:
        connection.execute("BEGIN IMMEDIATE")
        tenant = connection.execute("SELECT status FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if tenant is None or tenant["status"] != "active":
            raise ValueError("Selected active tenant was not found")
        provider = connection.execute(
            "SELECT * FROM provider_connections WHERE tenant_id=? AND id=? AND issuer=?",
            (tenant_id, provider_id, issuer),
        ).fetchone()
        if provider is None:
            raise ValueError("Selected provider was not found in the tenant")
        audited_provider_id = provider["id"]
        if provider["status"] not in ("pending_approval", "active"):
            raise ValueError("Suspended or retired provider cannot be recovered")
        if provider["status"] == "active" and (
            provider["jwks_url"] != jwks_url or provider["audience"] != audience
        ):
            raise ValueError("Recovery cannot change active provider configuration")
        if provider["bootstrap_subject"] not in (None, subject):
            raise ValueError("Provider is restricted to a different subject")

        identity = connection.execute(
            """SELECT e.id,e.user_id,e.status identity_status,e.subject,u.status user_status,
                      m.status membership_status
               FROM external_identities e
               JOIN users u ON u.id=e.user_id
               JOIN tenant_memberships m ON m.tenant_id=e.tenant_id AND m.user_id=e.user_id
               WHERE e.tenant_id=? AND e.provider_connection_id=? AND e.subject=?""",
            (tenant_id, provider_id, subject),
        ).fetchall()
        if len(identity) != 1:
            raise ValueError("Recovery target must identify exactly one existing identity")
        target = identity[0]
        audited_identity_id = target["id"]
        if (target["identity_status"] != "active" or target["user_status"] != "active"
                or target["membership_status"] != "active"):
            raise ValueError("Disabled identity, user, or membership cannot be recovered")
        used = connection.execute(
            """SELECT 1 FROM identity_audit_events WHERE tenant_id=?
               AND action='administrator.emergency_recovery'
               AND json_extract(details_json,'$.nonce')=?""",
            (tenant_id, approval["nonce"]),
        ).fetchone()
        if used:
            raise ValueError("Recovery authorization has already been used")

        admin_role = connection.execute(
            "SELECT id FROM roles WHERE tenant_id=? AND name='tenant_admin'", (tenant_id,)
        ).fetchone()
        if admin_role is None:
            raise ValueError("Tenant administrator role is missing")
        active_admin_grant = connection.execute(
            """SELECT id,source_kind,source_key FROM membership_role_grants
               WHERE tenant_id=? AND user_id=? AND role_id=?
               AND revoked_at IS NULL LIMIT 1""",
            (tenant_id, target["user_id"], admin_role["id"]),
        ).fetchone()
        emergency_grant = connection.execute(
            """SELECT id,revoked_at FROM membership_role_grants
               WHERE tenant_id=? AND user_id=? AND role_id=?
                 AND source_kind='administrator' AND source_key=?""",
            (tenant_id, target["user_id"], admin_role["id"],
             "emergency-recovery:" + hashlib.sha256(
                 (tenant_id + "\0" + provider_id + "\0" + subject).encode()).hexdigest()),
        ).fetchone()
        if emergency_grant and emergency_grant["revoked_at"] is not None:
            raise ValueError("Previously revoked emergency grant cannot be reactivated")

        if provider["status"] == "pending_approval":
            connection.execute(
                """UPDATE provider_connections SET jwks_url=?,audience=?,bootstrap_subject=?,
                   config_version=config_version+1,status='active',approved_by=?,
                   approved_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP
                   WHERE tenant_id=? AND id=? AND status='pending_approval'""",
                (jwks_url, audience, subject, target["user_id"], tenant_id, provider_id),
            )
            _audit(connection, tenant_id, "provider.activated", "success",
                   provider_id=provider_id, identity_id=target["id"], request_id=request_id,
                   source_ip=source_ip, details={"operation": _RECOVERY_OPERATION,
                                                 "operator_context": "ed25519_signed_approval",
                                                 "operator_reference": approval["reference"],
                                                 "subject_scoped": True})
        grant_created = active_admin_grant is None and emergency_grant is None
        source_key = "emergency-recovery:" + hashlib.sha256(
            (tenant_id + "\0" + provider_id + "\0" + subject).encode()).hexdigest()
        if grant_created:
            connection.execute(
                """INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,
                   source_key,granted_by) VALUES(?,?,?,?,'administrator',?,?)""",
                ("mrg_" + uuid.uuid4().hex, tenant_id, target["user_id"], admin_role["id"],
                 source_key, target["user_id"]),
            )
        _audit(connection, tenant_id, "administrator.emergency_recovery", "success",
               provider_id=provider_id, identity_id=target["id"],
               request_id=request_id, source_ip=source_ip,
               details={"operation": _RECOVERY_OPERATION, "target_user_id": target["user_id"],
                        "target_membership": f"{tenant_id}:{target['user_id']}",
                        "granted_role": "tenant_admin", "grant_created": grant_created,
                        "grant_source_kind": "administrator" if grant_created else active_admin_grant["source_kind"],
                        "grant_source_key": source_key if grant_created else active_admin_grant["source_key"],
                        "recovery_source_key": source_key,
                        "operator_reference": approval["reference"],
                        "operator_key_fingerprint": approval["operator_key_fingerprint"],
                        "operator_context": "ed25519_signed_approval", "nonce": approval["nonce"]})
        connection.commit()
        return target["user_id"]
    except Exception as exc:
        connection.rollback()
        try:
            tenant_exists = connection.execute("SELECT 1 FROM tenants WHERE id=?", (tenant_id,)).fetchone()
            if tenant_exists:
                _audit(connection, tenant_id, "administrator.emergency_recovery", "failure",
                       provider_id=audited_provider_id, identity_id=audited_identity_id,
                       request_id=request_id, source_ip=source_ip,
                       details={"category": "recovery_denied"})
                connection.commit()
        except Exception:
            connection.rollback()
        logger.warning("Emergency administrator recovery denied (category=%s)",
                       type(exc).__name__)
        raise
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    bootstrap_cmd = commands.add_parser("bootstrap", help="Create the initial administrator")
    recover_cmd = commands.add_parser("recover", help="Recover one existing identity using signed approval")
    for command in (bootstrap_cmd, recover_cmd):
        command.add_argument("--tenant", required=True, help="Exact active tenant ID")
        command.add_argument("--issuer", required=True, help="Exact provider issuer")
        command.add_argument("--subject", required=True, help="Exact independently verified IdP subject")
        command.add_argument("--jwks-url", required=True, help="Explicit provider HTTPS JWKS URL")
        command.add_argument("--audience", required=True, help="Explicit API token audience")
    bootstrap_cmd.add_argument("--email")
    bootstrap_cmd.add_argument("--display-name")
    recover_cmd.add_argument("--provider", required=True, help="Exact provider connection ID")
    recover_cmd.add_argument("--authorization-file", required=True,
                              help="Operator-signed, target-bound short-lived approval JSON")
    args = parser.parse_args()
    try:
        if args.command == "bootstrap":
            user_id = bootstrap(args.tenant, args.issuer, args.subject, jwks_url=args.jwks_url,
                                audience=args.audience, email=args.email, display_name=args.display_name)
        else:
            user_id = emergency_recover(
                args.tenant, args.provider, args.issuer, args.subject, jwks_url=args.jwks_url,
                audience=args.audience, authorization_file=args.authorization_file,
            )
    except ValueError as exc:
        parser.error(str(exc))
    except sqlite3.Error:
        parser.error("Bootstrap transaction rolled back; consult the identity audit record")
    print(f"Bootstrap completed for tenant {args.tenant}: user_id={user_id}")


if __name__ == "__main__":
    main()
