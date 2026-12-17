"""Local-operator provisioning for tenant-bound Ed25519 event workloads.

Private keys are written once to an exclusive mode-0600 file. The database
stores only the public key; this command never prints key material.
"""
import argparse
import getpass
import os
import re
import sqlite3
import sys
import uuid
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.database.connection import get_connection, transaction
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text

_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _write_private_key(path: Path, key: Ed25519PrivateKey):
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(pem)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(path, 0o600)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _actor():
    username = getpass.getuser()
    return "operator:" + (username[:100] if username else "unknown")


def load_public_key(pem_text):
    """Raw Ed25519 public key from a PEM public key (made on the collector's own machine)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(pem_text, (str, bytes)) or len(pem_text) > 4096:
        raise ValueError("public key is invalid")
    data = pem_text.encode("ascii", "strict") if isinstance(pem_text, str) else pem_text
    if b"PRIVATE" in data:
        raise ValueError("this is a private key; give the public key only")
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError) as exc:
        raise ValueError("public key is not a valid PEM public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be Ed25519")
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def issue_workload_key(*, tenant_id, private_key_file=None, source_id=None,
                       source_instance_id=None, connector_id=None,
                       product=None, product_version=None, workload_id=None,
                       expires_in_days=90, public_key_pem=None):
    """Register a workload key. Either generate the pair here (private_key_file) or register only the
    public half of a pair made on the collector's own machine (public_key_pem): then no secret moves."""
    if not isinstance(tenant_id, str) or not _TOKEN.fullmatch(tenant_id):
        raise ValueError("tenant_id is invalid")
    if not isinstance(expires_in_days, int) or not 1 <= expires_in_days <= 365:
        raise ValueError("expires_in_days must be between 1 and 365")
    if (private_key_file is None) == (public_key_pem is None):
        raise ValueError("give exactly one of private_key_file or public_key_pem")
    if public_key_pem is not None:
        key_path, private_key = None, None
        public_key = load_public_key(public_key_pem)
    else:
        key_path = Path(private_key_file).expanduser()
        if not key_path.parent.is_dir():
            raise ValueError("private key parent directory must already exist")
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
    now = utc_now()
    now_text = utc_text(now)
    expires_text = utc_text(now + timedelta(days=expires_in_days))
    key_id = "wlk_" + uuid.uuid4().hex
    actor_id = _actor()
    created_file = False
    try:
        if private_key is not None:
            _write_private_key(key_path, private_key)
            created_file = True
        connection = get_connection()
        try:
            with transaction(connection):
                tenant = connection.execute(
                    "SELECT 1 FROM tenants WHERE id=? AND status='active'", (tenant_id,),
                ).fetchone()
                if tenant is None:
                    raise ValueError("active tenant not found")
                if workload_id is None:
                    for name, value in (("source_id", source_id),
                                        ("source_instance_id", source_instance_id),
                                        ("connector_id", connector_id)):
                        if not isinstance(value, str) or not _TOKEN.fullmatch(value):
                            raise ValueError(f"{name} is invalid")
                    if not isinstance(product, str) or not product.strip() or len(product) > 128:
                        raise ValueError("product is invalid")
                    if product_version is not None and (
                        not isinstance(product_version, str) or not product_version.strip()
                        or len(product_version) > 128
                    ):
                        raise ValueError("product_version is invalid")
                    workload_id = "wli_" + uuid.uuid4().hex
                    connection.execute(
                        """INSERT INTO event_workloads
                           (tenant_id,workload_id,source_id,source_instance_id,source_product,
                            source_product_version,connector_id,status,created_at,created_by)
                           VALUES(?,?,?,?,?,?,?,'active',?,?)""",
                        (tenant_id, workload_id, source_id, source_instance_id, product,
                         product_version, connector_id, now_text, actor_id),
                    )
                    action = "event.workload.created"
                else:
                    if not _TOKEN.fullmatch(workload_id):
                        raise ValueError("workload_id is invalid")
                    workload = connection.execute(
                        "SELECT status FROM event_workloads WHERE tenant_id=? AND workload_id=?",
                        (tenant_id, workload_id),
                    ).fetchone()
                    if workload is None or workload["status"] != "active":
                        raise ValueError("active workload not found")
                    action = "event.workload.key_issued"
                connection.execute(
                    """INSERT INTO event_workload_keys
                       (tenant_id,key_id,workload_id,public_key,status,not_before,expires_at,created_at)
                       VALUES(?,?,?,?,'active',?,?,?)""",
                    (tenant_id, key_id, workload_id, public_key, now_text, expires_text, now_text),
                )
                append_event_audit(
                    connection, tenant_id=tenant_id, actor_type="system", actor_id=actor_id,
                    action=action, resource_type="event_workload", resource_id=workload_id,
                    outcome="success", reason="local operator credential provisioning",
                )
        finally:
            connection.close()
    except Exception:
        if created_file:
            try:
                key_path.unlink()
            except OSError:
                pass
        raise
    return {
        "tenant_id": tenant_id,
        "workload_id": workload_id,
        "key_id": key_id,
        "expires_at": expires_text,
        **({"private_key_file": str(key_path)} if key_path else {"public_key_only": "true"}),
    }


def revoke_workload_key(*, tenant_id, key_id):
    if not isinstance(tenant_id, str) or not _TOKEN.fullmatch(tenant_id):
        raise ValueError("tenant_id is invalid")
    if not isinstance(key_id, str) or not _TOKEN.fullmatch(key_id):
        raise ValueError("key_id is invalid")
    connection = get_connection()
    try:
        with transaction(connection):
            row = connection.execute(
                """SELECT workload_id,status FROM event_workload_keys
                   WHERE tenant_id=? AND key_id=?""", (tenant_id, key_id),
            ).fetchone()
            if row is None:
                raise ValueError("credential not found")
            if row["status"] == "revoked":
                raise ValueError("credential already revoked")
            now_text = utc_text(utc_now())
            connection.execute(
                """UPDATE event_workload_keys SET status='revoked',revoked_at=?
                   WHERE tenant_id=? AND key_id=? AND status='active'""",
                (now_text, tenant_id, key_id),
            )
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="system", actor_id=_actor(),
                action="event.workload.key_revoked", resource_type="event_workload",
                resource_id=row["workload_id"], outcome="success",
                reason="local operator credential revocation",
            )
        return {"tenant_id": tenant_id, "workload_id": row["workload_id"], "key_id": key_id}
    finally:
        connection.close()


def revoke_workload(*, tenant_id, workload_id):
    if not isinstance(tenant_id, str) or not _TOKEN.fullmatch(tenant_id):
        raise ValueError("tenant_id is invalid")
    if not isinstance(workload_id, str) or not _TOKEN.fullmatch(workload_id):
        raise ValueError("workload_id is invalid")
    connection = get_connection()
    try:
        with transaction(connection):
            row = connection.execute(
                "SELECT status FROM event_workloads WHERE tenant_id=? AND workload_id=?",
                (tenant_id, workload_id),
            ).fetchone()
            if row is None or row["status"] != "active":
                raise ValueError("active workload not found")
            now_text = utc_text(utc_now())
            connection.execute(
                "UPDATE event_workload_keys SET status='revoked',revoked_at=? WHERE tenant_id=? AND workload_id=? AND status='active'",
                (now_text, tenant_id, workload_id),
            )
            connection.execute(
                "UPDATE event_workloads SET status='revoked',revoked_at=? WHERE tenant_id=? AND workload_id=?",
                (now_text, tenant_id, workload_id),
            )
            append_event_audit(
                connection, tenant_id=tenant_id, actor_type="system", actor_id=_actor(),
                action="event.workload.revoked", resource_type="event_workload",
                resource_id=workload_id, outcome="success",
                reason="local operator workload revocation",
            )
        return {"tenant_id": tenant_id, "workload_id": workload_id, "status": "revoked"}
    finally:
        connection.close()


from backend.database.operator_context import OperatorRefused, bind_tenant_context, load_env_file  # noqa: E402


def _bind_operator_context(tenant_id, user_id):
    """Workload tables use forced RLS: act inside a verified tenant context with tenant:manage."""
    if os.environ.get("SENTINEL_DATABASE_BACKEND", "sqlite").strip().lower() != "postgresql":
        return None
    if not user_id:
        raise PermissionError("--as-user <tenant administrator user ID> is required with PostgreSQL")
    try:
        bind_tenant_context(tenant_id, user_id, ["tenant:manage"])
    except OperatorRefused as exc:
        message = str(exc)
        if message.startswith("the user does not hold"):
            message = "the user does not hold an active tenant:manage grant in this tenant"
        raise PermissionError(message) from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description="Provision or revoke local event workloads")
    parser.add_argument("--env-file", help="load KEY=VALUE settings (e.g. the service .env) without a shell")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="create a workload and its first key")
    create.add_argument("--tenant", required=True)
    create.add_argument("--as-user", help="PostgreSQL: tenant administrator user ID (tenant:manage) to act as")
    create.add_argument("--source-id", required=True)
    create.add_argument("--source-instance-id", required=True)
    create.add_argument("--connector-id", required=True)
    create.add_argument("--product", required=True)
    create.add_argument("--product-version")
    create_key = create.add_mutually_exclusive_group(required=True)
    create_key.add_argument("--private-key-file", help="generate the key pair here and write the private key to this file")
    create_key.add_argument("--public-key-file", help="register only this PEM public key (made on the collector's machine)")
    create.add_argument("--expires-in-days", type=int, default=90)
    rotate = commands.add_parser("rotate", help="issue an overlapping key for a workload")
    rotate.add_argument("--tenant", required=True)
    rotate.add_argument("--as-user", help="PostgreSQL: tenant administrator user ID (tenant:manage) to act as")
    rotate.add_argument("--workload-id", required=True)
    rotate_key = rotate.add_mutually_exclusive_group(required=True)
    rotate_key.add_argument("--private-key-file", help="generate the key pair here and write the private key to this file")
    rotate_key.add_argument("--public-key-file", help="register only this PEM public key (made on the collector's machine)")
    rotate.add_argument("--expires-in-days", type=int, default=90)
    revoke_key = commands.add_parser("revoke-key", help="revoke one workload key")
    revoke_key.add_argument("--tenant", required=True)
    revoke_key.add_argument("--as-user", help="PostgreSQL: tenant administrator user ID (tenant:manage) to act as")
    revoke_key.add_argument("--key-id", required=True)
    revoke_all = commands.add_parser("revoke-workload", help="revoke a workload and every key")
    revoke_all.add_argument("--tenant", required=True)
    revoke_all.add_argument("--as-user", help="PostgreSQL: tenant administrator user ID (tenant:manage) to act as")
    revoke_all.add_argument("--workload-id", required=True)
    args = parser.parse_args(argv)
    if args.env_file:
        try:
            load_env_file(args.env_file)
            from backend.database.connection import reset_database_backend
            reset_database_backend()
        except (OSError, ValueError) as exc:
            print(f"event workload operation failed: cannot read {args.env_file} ({type(exc).__name__})", file=sys.stderr)
            return 1
    try:
        _bind_operator_context(args.tenant, args.as_user)
    except PermissionError as exc:
        print(f"event workload operation refused: {exc}", file=sys.stderr)
        return 2
    public_key_pem = None
    if getattr(args, "public_key_file", None):
        try:
            public_key_pem = Path(args.public_key_file).expanduser().read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError) as exc:
            print(f"event workload operation failed: cannot read the public key file ({type(exc).__name__})", file=sys.stderr)
            return 1
    try:
        if args.command == "create":
            result = issue_workload_key(
                tenant_id=args.tenant, source_id=args.source_id,
                source_instance_id=args.source_instance_id, connector_id=args.connector_id,
                product=args.product, product_version=args.product_version,
                private_key_file=args.private_key_file, expires_in_days=args.expires_in_days,
                public_key_pem=public_key_pem,
            )
        elif args.command == "rotate":
            result = issue_workload_key(
                tenant_id=args.tenant, workload_id=args.workload_id,
                private_key_file=args.private_key_file, expires_in_days=args.expires_in_days,
                public_key_pem=public_key_pem,
            )
        elif args.command == "revoke-key":
            result = revoke_workload_key(tenant_id=args.tenant, key_id=args.key_id)
        else:
            result = revoke_workload(tenant_id=args.tenant, workload_id=args.workload_id)
    except (ValueError, sqlite3.Error, OSError) as exc:
        print(f"event workload operation failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    for name, value in result.items():
        print(f"{name}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
