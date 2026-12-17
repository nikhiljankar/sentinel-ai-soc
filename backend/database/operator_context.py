"""Shared helpers for operator CLIs that act on the live database.

- load_env_file(): read KEY=VALUE files like systemd EnvironmentFile (no shell parsing,
  which breaks on '&' in connection strings and exposes secrets to the shell).
- use_dsn_file(): switch this process to another database login (e.g. sentinel_owner for
  identity provisioning, which the restricted app role may not perform).
- bind_tenant_context(): on PostgreSQL, act inside the same signed, database-verified tenant
  context the API uses, and require a permission through sentinel_lookup_permissions().
"""
import os
import re


class OperatorRefused(PermissionError):
    pass


def load_env_file(path):
    with open(path, encoding="utf-8") as stream:
        for raw in stream:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                os.environ[key] = value


def use_dsn_file(path):
    os.environ.pop("SENTINEL_POSTGRES_DSN", None)
    os.environ["SENTINEL_POSTGRES_DSN_FILE"] = os.path.expanduser(path)


def apply_settings(env_files=(), dsn_file=None):
    for path in env_files or ():
        load_env_file(path)
    if dsn_file:
        use_dsn_file(dsn_file)
    from backend.database.connection import reset_database_backend
    reset_database_backend()


def is_postgresql():
    return os.environ.get("SENTINEL_DATABASE_BACKEND", "sqlite").strip().lower() in ("postgres", "postgresql")


def bind_tenant_context(tenant_id, user_id, permissions):
    """Bind a signed tenant assertion for user_id and require every listed permission (PostgreSQL)."""
    if not is_postgresql():
        return
    if not user_id:
        raise OperatorRefused("an acting tenant administrator user ID is required with PostgreSQL")
    from backend.database.connection import get_connection, set_current_tenant_assertion
    from backend.database.tenant_context import create_tenant_context_assertion
    try:
        set_current_tenant_assertion(create_tenant_context_assertion(user_id, tenant_id))
    except RuntimeError as exc:
        raise OperatorRefused(f"tenant context signing is not configured ({exc})") from exc
    connection = None
    try:
        connection = get_connection()  # the database verifies the signed assertion here
        granted = {row[0] for row in connection.execute(
            "SELECT permission_code FROM sentinel_lookup_permissions(?, ?)", (tenant_id, user_id)).fetchall()}
    except Exception as exc:  # refusals arrive as sqlite3.Error or raw psycopg errors
        cause = exc.__cause__ or exc
        first = (str(cause).splitlines() or ["no detail"])[0][:200]
        raise OperatorRefused(f"the tenant context could not be verified for this user "
                              f"({type(cause).__name__}, SQLSTATE {getattr(cause, 'sqlstate', None) or 'unknown'}: {first})") from exc
    finally:
        if connection is not None:
            connection.close()
    missing = [permission for permission in permissions if permission not in granted]
    if missing:
        raise OperatorRefused(f"the user does not hold an active grant for: {', '.join(missing)}")


def operator_principal(tenant_id, user_id, permissions):
    """Bind a verified tenant context for a named tenant user and return a Principal holding `permissions`.

    For scheduled operator jobs (feed sync, notifications): they call the same service functions as the API, with the
    same permission checks and audit. On PostgreSQL the database verifies the signed assertion and the user's active
    grants; the assertion is single-use, so call this again before every service call.
    """
    import getpass

    from backend.identity.auth import Principal
    bind_tenant_context(tenant_id, user_id, permissions)
    actor = (getpass.getuser() or "operator")[:64]
    return Principal(user_id=user_id or "local-operator", tenant_id=tenant_id, issuer="sentinel-operator",
                     subject=f"operator:{actor}", permissions=frozenset(permissions),
                     provider_connection_id="", external_identity_id="")
