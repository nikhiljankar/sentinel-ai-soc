"""Native session-store regression. Use the disposable PostgreSQL fixture."""

from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from multiprocessing import get_context
import os
from pathlib import Path
import secrets

from cryptography.fernet import Fernet
import pytest

from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.identity.postgres_sessions import PostgresBrowserSessions, _digest
from test_real_infrastructure import real_postgres_backend  # noqa: F401


def _read_session(config, cipher_key, cookie):
    return PostgresBrowserSessions(PostgresBackend(config), Fernet(cipher_key)).get(cookie)


@pytest.mark.real_infrastructure
def test_shared_browser_session_lifecycle(real_postgres_backend, request):
    if os.environ.get("SENTINEL_REAL_NATIVE_CLIENTS") != "1":
        pytest.skip("Browser session lifecycle requires the explicitly enabled isolated fixture")
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    admin = real_postgres_backend
    role = "sentinel_browser_app"
    database = "browser_session_" + secrets.token_hex(8)
    password = secrets.token_urlsafe(32)
    with closing(admin.connect()) as connection:
        raw = connection._connection
        raw.autocommit = True
        assert not raw.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone()
        raw.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))

    def cleanup():
        with closing(admin.connect()) as connection:
            raw = connection._connection
            raw.autocommit = True
            raw.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(database)))
            raw.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))

    request.addfinalizer(cleanup)
    with closing(admin.connect()) as connection:
        connection._connection.autocommit = True
        connection._connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
    dsn = make_conninfo(admin.config.dsn, dbname=database)
    owner = PostgresBackend(PostgresConfig(dsn, tls_ca_file=admin.config.tls_ca_file))
    with closing(owner.connect()) as connection:
        connection._connection.execute(
            Path("infra/deployment/browser-sessions.sql").read_text(encoding="utf-8")
        )

    role_dsn = make_conninfo(dsn, user=role, password=password)
    config = PostgresConfig(role_dsn, tls_ca_file=admin.config.tls_ca_file)
    cipher_key = Fernet.generate_key()

    def worker():
        return PostgresBrowserSessions(PostgresBackend(config), Fernet(cipher_key))

    a, b = worker(), worker()
    key, session = a.create("synthetic-token", "tenant_default", 60)
    with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as pool:
        assert pool.submit(_read_session, config, cipher_key, key).result(timeout=15) == session
    restarted = worker()
    assert restarted.get(key) == session
    replacement, _ = restarted.create("synthetic-token", "tenant_default", 60, key)
    assert b.get(key) is None
    b.remove(replacement)
    assert worker().get(replacement) is None
    key, _ = a.create("synthetic-token", "tenant_default", 60)
    with owner.transaction() as connection:
        stored = connection.execute(
            "SELECT payload FROM sentinel_browser.sessions WHERE id_hash = ?", (_digest(key),)
        ).fetchone()[0]
        assert b"synthetic-token" not in stored
        connection.execute("UPDATE sentinel_browser.sessions SET idle_until = now() WHERE id_hash = ?",
                           (_digest(key),))
    assert worker().get(key) is None
    key, _ = a.create("synthetic-token", "tenant_default", 60)
    with owner.transaction() as connection:
        connection.execute(
            "UPDATE sentinel_browser.sessions SET expires_at = now(), idle_until = now() WHERE id_hash = ?",
            (_digest(key),),
        )
    assert worker().get(key) is None
