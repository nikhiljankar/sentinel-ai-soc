import os
import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar, Token
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from dataclasses import dataclass

DATABASE_PATH = Path(os.environ.get(
    "SENTINEL_DATABASE_PATH",
    Path(__file__).resolve().parent.parent / "sentinel.db",
))

# Authenticated tenant propagated transaction-locally to the database so that
# PostgreSQL row-level security (ADR-004) can enforce isolation. The value is
# request-scoped (asyncio task-local) and is never taken from client input.
_current_tenant: ContextVar[str | None] = ContextVar("sentinel_current_tenant", default=None)
_current_tenant_assertion: ContextVar["TenantContextAssertion | None"] = ContextVar(
    "sentinel_current_tenant_assertion", default=None
)


@dataclass(frozen=True)
class TenantContextAssertion:
    principal_id: str
    tenant_id: str
    expires_at: int
    nonce: str
    key_id: str
    signature: str


def set_current_tenant(tenant_id: str | None) -> Token[str | None]:
    """Bind a tenant and return a token that can restore the prior context."""
    _current_tenant_assertion.set(None)
    return _current_tenant.set(tenant_id)


def set_current_tenant_assertion(assertion: TenantContextAssertion) -> Token[str | None]:
    tenant_token = _current_tenant.set(assertion.tenant_id)
    _current_tenant_assertion.set(assertion)
    return tenant_token


def get_current_tenant_assertion() -> TenantContextAssertion | None:
    return _current_tenant_assertion.get()


def get_current_tenant() -> str | None:
    return _current_tenant.get()


def clear_current_tenant(token: Token[str | None] | None = None) -> None:
    """Clear the context, restoring a supplied prior context when possible."""
    if token is not None:
        reset_current_tenant(token)
    else:
        _current_tenant.set(None)
        _current_tenant_assertion.set(None)


def reset_current_tenant(token: Token[str | None]) -> None:
    """Restore a ContextVar to the exact state captured by ``set_current_tenant``."""
    _current_tenant.reset(token)
    _current_tenant_assertion.set(None)


@runtime_checkable
class ConnectionPort(Protocol):
    """Small DB-API surface consumed by the existing repositories."""

    def execute(self, sql: str, parameters: Any = ...): ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
    def close(self) -> None: ...


class PersistenceBackend(Protocol):
    """Connection and transaction provider seam for control-plane storage."""

    name: str

    def connect(self) -> ConnectionPort: ...
    def transaction(self, connection: ConnectionPort | None = None): ...


class SQLiteBackend:
    """Existing SQLite behavior behind a replaceable backend boundary."""

    name = "sqlite"

    def __init__(self, path_provider):
        self._path_provider = path_provider

    def connect(self):
        connection = sqlite3.connect(self._path_provider(), timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.create_function("sentinel_retention_allowed", 3, lambda *_: 0)
        connection.create_function("sentinel_outbox_archive_allowed", 3, lambda *_: 0)
        return connection

    @contextmanager
    def transaction(self, connection=None):
        owned = connection is None
        conn = connection or self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            if owned:
                conn.close()


def build_database_backend(environ=None) -> PersistenceBackend:
    environ = os.environ if environ is None else environ
    name = environ.get("SENTINEL_DATABASE_BACKEND", "sqlite").strip().lower()
    if name == "sqlite":
        return SQLiteBackend(lambda: DATABASE_PATH)
    if name in {"postgres", "postgresql"}:
        from backend.database.postgres import PostgresBackend, PostgresConfig
        return PostgresBackend(PostgresConfig.from_environment(environ))
    raise ValueError("SENTINEL_DATABASE_BACKEND must be 'sqlite' or 'postgresql'")


_backend: PersistenceBackend = build_database_backend()


def get_database_backend() -> PersistenceBackend:
    return _backend


def reset_database_backend(environ=None) -> PersistenceBackend:
    """Rebuild the backend after settings change, e.g. when a CLI loads an env file."""
    global _backend
    _backend = build_database_backend(environ)
    return _backend


def get_connection():
    return _backend.connect()


@contextmanager
def transaction(connection=None):
    if connection is not None and getattr(connection, "dialect", None) == "postgresql":
        with connection.transaction() as conn:
            yield conn
        return
    with _backend.transaction(connection) as conn:
        yield conn
