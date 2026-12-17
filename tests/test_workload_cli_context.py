"""Workload CLI on PostgreSQL must act inside a verified tenant context."""
import pytest

from backend.events import workloads


def test_postgresql_requires_an_acting_tenant_administrator(monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE_BACKEND", "postgresql")
    with pytest.raises(PermissionError, match="--as-user"):
        workloads._bind_operator_context("tenant_default", None)


def test_postgresql_refuses_when_tenant_context_signing_is_missing(monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE_BACKEND", "postgresql")
    monkeypatch.delenv("SENTINEL_TENANT_CONTEXT_KEY_ID", raising=False)
    monkeypatch.delenv("SENTINEL_TENANT_CONTEXT_SECRET_HEX", raising=False)
    with pytest.raises(PermissionError, match="signing is not configured"):
        workloads._bind_operator_context("tenant_default", "user_admin")


def test_cli_returns_refusal_code_without_touching_the_database(monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_DATABASE_BACKEND", "postgresql")
    monkeypatch.setattr(workloads, "issue_workload_key", lambda **_: pytest.fail("must not run"))
    code = workloads.main(["create", "--tenant", "tenant_default", "--source-id", "s", "--source-instance-id", "i",
                           "--connector-id", "c", "--product", "p", "--private-key-file", "/nonexistent/key.pem"])
    assert code == 2
    assert "--as-user" in capsys.readouterr().err


def test_sqlite_keeps_local_behavior(monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE_BACKEND", "sqlite")
    assert workloads._bind_operator_context("tenant_default", None) is None


def test_env_file_is_loaded_without_shell_parsing(tmp_path, monkeypatch):
    env = tmp_path / "service.env"
    env.write_text("# comment\nSENTINEL_X_DSN=postgresql://u:p@h/db?a=1&b=2\nSENTINEL_X_QUOTED='quoted value'\nnot a setting\n")
    monkeypatch.delenv("SENTINEL_X_DSN", raising=False)
    monkeypatch.delenv("SENTINEL_X_QUOTED", raising=False)
    workloads.load_env_file(env)
    import os
    assert os.environ["SENTINEL_X_DSN"] == "postgresql://u:p@h/db?a=1&b=2"
    assert os.environ["SENTINEL_X_QUOTED"] == "quoted value"
    monkeypatch.delenv("SENTINEL_X_DSN")
    monkeypatch.delenv("SENTINEL_X_QUOTED")
