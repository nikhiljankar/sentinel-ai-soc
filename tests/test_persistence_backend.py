import pytest

from backend.database.connection import (
    get_connection,
    get_database_backend,
    transaction,
)


def test_sqlite_backend_seam_keeps_existing_connection_and_rollback(api_env):
    _, _, database_path = api_env
    backend = get_database_backend()
    assert backend.name == "sqlite"
    connection = get_connection()
    try:
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        with pytest.raises(RuntimeError), transaction(connection):
            connection.execute(
                "INSERT INTO tenants(id,name,status) VALUES(?,?,?)",
                ("rollback_tenant", "Rollback", "active"),
            )
            raise RuntimeError("rollback")
        assert connection.execute(
            "SELECT 1 FROM tenants WHERE id='rollback_tenant'"
        ).fetchone() is None
    finally:
        connection.close()


def test_sqlite_backend_points_at_test_database(api_env):
    _, _, database_path = api_env
    connection = get_database_backend().connect()
    try:
        assert str(database_path) in str(connection.execute("PRAGMA database_list").fetchone()[2])
        # These representative control-plane repositories still share the
        # backend transaction provider; broader tenant/user/asset/audit and
        # detection/alert/outbox paths are exercised by the API suites.
        for table in ("tenants", "users", "assets", "audit_events",
                      "detection_alerts", "event_outbox"):
            assert connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone() is not None
    finally:
        connection.close()
