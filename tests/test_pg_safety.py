"""The PostgreSQL test guard must stop the run for a live server and allow a disposable one."""
import pg_safety
import pytest


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch):
    monkeypatch.setattr(pg_safety, "_checked", {})


def test_live_server_stops_the_run(monkeypatch):
    pytest.importorskip("psycopg")
    monkeypatch.setattr(pg_safety, "_find_protected", lambda _psycopg, _dsn: "sentinel_dev")
    with pytest.raises(pytest.exit.Exception) as stopped:
        pg_safety.require_disposable("postgresql://u:p@127.0.0.1:55432/other")
    assert "sentinel_dev" in str(stopped.value) and "p@" not in str(stopped.value)


def test_disposable_server_is_allowed_and_checked_once(monkeypatch):
    pytest.importorskip("psycopg")
    calls = []
    monkeypatch.setattr(pg_safety, "_find_protected", lambda _psycopg, dsn: calls.append(dsn))
    dsn = "postgresql://u:p@127.0.0.1:55433/sentinel_test"
    assert pg_safety.require_disposable(dsn) == dsn
    assert pg_safety.require_disposable(dsn) == dsn
    assert len(calls) == 1


def test_protected_list_is_configurable(monkeypatch):
    monkeypatch.setenv("SENTINEL_PROTECTED_DATABASES", " sentinel_dev , prod_db ,")
    assert pg_safety.protected_databases() == ["sentinel_dev", "prod_db"]
    monkeypatch.delenv("SENTINEL_PROTECTED_DATABASES")
    assert pg_safety.protected_databases() == ["sentinel_dev"]


def test_empty_dsn_passes_through():
    assert pg_safety.require_disposable(None) is None
    assert pg_safety.require_disposable("") == ""
