import hashlib
import hmac
import os
import secrets
import time
import argparse
import re

from backend.database.connection import TenantContextAssertion

_MAX_ASSERTION_SECONDS = 900


def _signing_credentials(environ):
    environ = os.environ if environ is None else environ
    key_id = environ.get("SENTINEL_TENANT_CONTEXT_KEY_ID", "").strip()
    secret_hex = environ.get("SENTINEL_TENANT_CONTEXT_SECRET_HEX", "").strip().lower()
    if not key_id or len(key_id) > 128:
        raise RuntimeError("Tenant context key ID is not configured")
    if len(secret_hex) != 64:
        raise RuntimeError("Tenant context secret is not configured")
    try:
        secret = bytes.fromhex(secret_hex)
    except ValueError as exc:
        raise RuntimeError("Tenant context secret is not valid hexadecimal") from exc
    if len(secret) != 32:
        raise RuntimeError("Tenant context secret must be 32 bytes")
    return key_id, secret


def create_tenant_context_assertion(principal_id, tenant_id, environ=None):
    if not isinstance(principal_id, str) or not principal_id or len(principal_id) > 500:
        raise RuntimeError("Trusted tenant context principal is invalid")
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 200:
        raise RuntimeError("Trusted tenant context tenant is invalid")
    key_id, secret = _signing_credentials(environ)
    expires_at = int(time.time()) + 300
    nonce = secrets.token_hex(16)
    payload = "\n".join((
        "SENTINEL-TENANT-ASSERTION-V1",
        principal_id,
        tenant_id,
        str(expires_at),
        nonce,
    ))
    signature = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return TenantContextAssertion(
        principal_id=principal_id,
        tenant_id=tenant_id,
        expires_at=expires_at,
        nonce=nonce,
        key_id=key_id,
        signature=signature,
    )


def bind_verified_collector(connection, *, tenant_id, workload_id, workload_key_id, public_key):
    """Bind only the current PostgreSQL transaction after Ed25519 verification."""
    signer, secret = _signing_credentials(None)
    fingerprint = hashlib.sha256(public_key).hexdigest()
    expires_at = int(time.time()) + 45
    nonce = secrets.token_hex(16)
    payload = "\n".join(("SENTINEL-COLLECTOR-ASSERTION-V1", tenant_id, workload_id,
                         workload_key_id, fingerprint, str(expires_at), nonce, signer))
    signature = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    connection.execute("SELECT sentinel_bind_collector_context(?,?,?,?,?,?,?,?)",
                       (tenant_id, workload_id, workload_key_id, fingerprint,
                        expires_at, nonce, signer, signature))


def provision_tenant_context_key(*, dsn, key_id, secret_hex):
    if not isinstance(key_id, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", key_id) is None:
        raise RuntimeError("Tenant context key ID is invalid")
    if len(secret_hex) != 64:
        raise RuntimeError("Tenant context secret must be 32 bytes")
    try:
        secret = bytes.fromhex(secret_hex.lower())
    except ValueError as exc:
        raise RuntimeError("Tenant context secret is invalid") from exc
    if len(secret) != 32:
        raise RuntimeError("Tenant context secret must be 32 bytes")
    import psycopg
    connection = psycopg.connect(dsn)
    try:
        with connection.transaction():
            connection.execute(
                "INSERT INTO tenant_context_keys(key_id,secret_hex,active) "
                "VALUES(%s,%s,TRUE) "
                "ON CONFLICT(key_id) DO UPDATE "
                "SET secret_hex=EXCLUDED.secret_hex,active=TRUE",
                (key_id, secret.hex()),
            )
    finally:
        connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(add_help=True)
    sub = parser.add_subparsers(dest="command", required=True)
    provision = sub.add_parser("provision")
    provision.add_argument("--dsn", required=True)
    provision.add_argument("--key-id", required=True)
    provision.add_argument("--secret-env", default="SENTINEL_TENANT_CONTEXT_SECRET_HEX")
    args = parser.parse_args(argv)
    if args.command == "provision":
        secret_hex = os.environ.get(args.secret_env, "")
        provision_tenant_context_key(dsn=args.dsn, key_id=args.key_id, secret_hex=secret_hex)
        print("Tenant context key provisioned")


if __name__ == "__main__":
    main()
