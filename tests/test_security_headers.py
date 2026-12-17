"""H1: security headers on every response and API docs off by default (ZAP scan, audit F5)."""
import importlib

from test_api_security import auth

from backend.core.security_headers import api_docs_enabled


def test_api_responses_carry_security_headers(api_env):
    client, token, _ = api_env
    for response in (client.get("/api/v1/tenants", headers=auth(token("subject-a"))),   # 200
                     client.get("/api/v1/tenants"),                                     # 401
                     client.get("/api/v1/tenants/tenant_default/no-such-route", headers=auth(token("subject-a")))):  # 404
        headers = response.headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert "default-src 'none'" in headers["content-security-policy"]
        assert "frame-ancestors 'none'" in headers["content-security-policy"]
        assert headers["cache-control"] == "no-store"
        assert "strict-transport-security" not in headers  # plain HTTP: no HSTS


def test_docs_are_off_by_default(api_env):
    client, _, _ = api_env
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path
    assert api_docs_enabled({}) is False and api_docs_enabled({"SENTINEL_API_DOCS": "1"}) is True


def test_docs_can_be_enabled_explicitly(monkeypatch):
    monkeypatch.setenv("SENTINEL_API_DOCS", "1")
    from backend import main
    reloaded = importlib.reload(main)
    try:
        assert reloaded.app.openapi_url == "/openapi.json" and reloaded.app.docs_url == "/docs"
    finally:
        monkeypatch.delenv("SENTINEL_API_DOCS")
        importlib.reload(main)
