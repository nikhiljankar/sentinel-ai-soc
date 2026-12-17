"""Refuse to run PostgreSQL tests against a server that holds live data.

Tests create schemas, databases and cluster-wide roles, so they may only run
against a disposable server. A server is treated as live when it contains any
database named in SENTINEL_PROTECTED_DATABASES (default: ``sentinel_dev``, the
live VM database). Roles are shared by every database of a server, so the check
is per server, not per database.
"""
from __future__ import annotations

import os

import pytest

DEFAULT_PROTECTED = "sentinel_dev"
_checked: dict[tuple, str | None] = {}


def protected_databases() -> list[str]:
    raw = os.environ.get("SENTINEL_PROTECTED_DATABASES", DEFAULT_PROTECTED)
    return [name.strip() for name in raw.split(",") if name.strip()]


def require_disposable(dsn: str | None) -> str | None:
    """Return ``dsn`` unchanged; stop the test run if it points at a live server."""
    if not dsn:
        return dsn
    psycopg = pytest.importorskip("psycopg")
    from psycopg.conninfo import conninfo_to_dict

    params = conninfo_to_dict(dsn)
    key = (params.get("host"), params.get("port"), params.get("hostaddr"))
    if key not in _checked:
        _checked[key] = _find_protected(psycopg, dsn)
    found = _checked[key]
    if found:
        pytest.exit(
            f"REFUSED: PostgreSQL server {params.get('host')}:{params.get('port')} holds the protected "
            f"database {found!r}; tests may only use a disposable server. "
            "Start one with tools/ops/test_postgres.sh up (see docs/testing.md).",
            returncode=4,
        )
    return dsn


def _find_protected(psycopg, dsn: str) -> str | None:
    names = protected_databases()
    if not names:
        return None
    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            row = connection.execute(
                "SELECT datname FROM pg_database WHERE datname = ANY(%s) ORDER BY datname LIMIT 1",
                (names,),
            ).fetchone()
    except psycopg.Error:
        # Unreachable servers are reported by the calling fixture (normally a skip).
        return None
    return row[0] if row else None
