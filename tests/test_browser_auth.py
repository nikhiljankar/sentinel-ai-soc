from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware

from backend.identity import browser_auth, browser_sessions


def test_browser_sessions_expire_and_do_not_repr_secrets(monkeypatch):
    clock = SimpleNamespace(monotonic=lambda: 100.0)
    monkeypatch.setattr(browser_sessions, 'time', clock)
    key, session = browser_sessions.create('synthetic-token', 'tenant_default', 10)
    try:
        assert browser_sessions.get(key) == session
        assert 'synthetic-token' not in repr(session) and session.csrf not in repr(session)
        clock.monotonic = lambda: 111.0
        assert browser_sessions.get(key) is None
    finally:
        browser_sessions.remove(key)


def test_cookie_auth_keeps_tenant_role_and_csrf_boundaries(api_env, monkeypatch):
    from backend import main

    client, token, _ = api_env
    monkeypatch.setattr(main.app.state, 'browser_auth_settings', SimpleNamespace(origin='https://test.example'), raising=False)
    key, session = browser_sessions.create(token('subject-a'), 'tenant_default', 60)
    cookie = {'Cookie': browser_sessions.COOKIE + '=' + key}
    try:
        me = client.get('/api/v1/me', headers=cookie)
        assert me.status_code == 200 and me.json()['tenant_id'] == 'tenant_default'
        assert client.get('/api/v1/me', headers={**cookie, 'X-Tenant-ID': 'tenant_b'}).status_code == 403
        payload = {'asset_name': 'csrf-test', 'ip_address': '192.0.2.5', 'asset_type': 'server', 'operating_system': 'test'}
        assert client.post('/assets', headers=cookie, json=payload).status_code == 403
        assert client.post('/assets', headers={**cookie, 'Origin': 'https://evil.example', 'X-CSRF-Token': session.csrf}, json=payload).status_code == 403
        assert client.post('/assets', headers={**cookie, 'Origin': 'https://test.example', 'X-CSRF-Token': session.csrf}, json=payload).status_code == 201
    finally:
        browser_sessions.remove(key)

    limited_key, limited = browser_sessions.create(token('subject-ro'), 'tenant_default', 60)
    headers = {'Cookie': browser_sessions.COOKIE + '=' + limited_key,
               'Origin': 'https://test.example', 'X-CSRF-Token': limited.csrf}
    try:
        assert client.post('/assets', headers=headers, json=payload).status_code == 403
    finally:
        browser_sessions.remove(limited_key)


def test_login_callback_cookie_logout_and_state_failure(api_env, monkeypatch):
    _, issue_token, _ = api_env
    settings = browser_auth.Settings('https://issuer.test', 'test-client', 'not-a-real-client-secret',
                                     'https://testserver', 's' * 48)
    assert settings.client_secret not in repr(settings) and settings.session_key not in repr(settings)
    app = FastAPI()
    app.state.browser_auth_settings = settings
    app.add_middleware(SessionMiddleware, secret_key=settings.session_key, session_cookie='__Host-sentinel-oidc',
                       max_age=300, same_site='lax', https_only=True, path='/')
    app.include_router(browser_auth.router)

    async def public_addresses(host):
        return ['203.0.113.8']
    monkeypatch.setattr(browser_auth, '_public_addresses', public_addresses)

    class Provider:
        async def authorize_redirect(self, request, redirect_uri):
            request.session['test_state'] = 'expected-state'
            return RedirectResponse('https://issuer.test/login', status_code=302)

        async def authorize_access_token(self, request, **kwargs):
            if request.query_params.get('state') != request.session.pop('test_state', None):
                raise ValueError('invalid state')
            return {'access_token': issue_token('subject-a'), 'userinfo': {'sub': 'subject-a'}, 'expires_in': 60}

    monkeypatch.setattr(browser_auth, 'client_for', lambda settings: Provider())
    with TestClient(app, base_url='https://testserver', follow_redirects=False) as client:
        assert client.get('/api/v1/browser-auth/start?tenant=tenant_default').status_code == 302
        assert client.get('/api/v1/browser-auth/callback?state=wrong').status_code == 401
        assert client.get('/api/v1/browser-auth/start?tenant=tenant_default').status_code == 302
        callback = client.get('/api/v1/browser-auth/callback?state=expected-state')
        assert callback.status_code == 303
        cookie_header = callback.headers.get('set-cookie', '')
        assert '__Host-sentinel-session=' in cookie_header and 'HttpOnly' in cookie_header and 'Secure' in cookie_header
        assert 'eyJ' not in cookie_header
        session = client.get('/api/v1/browser-auth/session')
        assert session.status_code == 200 and session.headers['cache-control'] == 'no-store'
        assert 'access_token' not in session.json() and session.json()['tenant_id'] == 'tenant_default'
        csrf = session.json()['csrf_token']
        assert client.post('/api/v1/browser-auth/logout', headers={'Origin': 'https://testserver'}).status_code == 403
        assert client.post('/api/v1/browser-auth/logout', headers={'Origin': 'https://testserver', 'X-CSRF-Token': csrf}).status_code == 200
        assert client.get('/api/v1/browser-auth/session').status_code == 401


def test_identity_tls_requires_explicit_deployment_trust():
    import ssl

    from backend.security.transport import identity_tls_context

    deployment = {"SENTINEL_TRANSPORT_PROFILE": "deployment"}
    with pytest.raises(ValueError, match="SENTINEL_IDP_TLS_CA"):
        identity_tls_context(deployment)
    context = identity_tls_context({**deployment, "SENTINEL_IDP_TLS_CA": ssl.get_default_verify_paths().cafile})
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.maximum_version == ssl.TLSVersion.TLSv1_3


# ---------- G2.1: browser sign-in against the fixed local development Keycloak ----------

LOCAL_ISSUER = "https://sentinel-idp.test/realms/sentinel-dev"


def _bff_env(tmp_path, **extra):
    secret, signing = tmp_path / "client.secret", tmp_path / "session.key"
    secret.write_text("s" * 32)
    signing.write_text("k" * 48)
    return {"SENTINEL_BFF_ISSUER": LOCAL_ISSUER, "SENTINEL_BFF_CLIENT_ID": "sentinel-web",
            "SENTINEL_BFF_PUBLIC_ORIGIN": "https://sentinel.test",
            "SENTINEL_BFF_CLIENT_SECRET_FILE": str(secret), "SENTINEL_BFF_SESSION_KEY_FILE": str(signing), **extra}


def _local_ca(tmp_path):
    import subprocess
    ca = tmp_path / "ca.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test-ca",
                    "-keyout", str(tmp_path / "ca.key"), "-out", str(ca)], check=True, capture_output=True)
    return ca


def test_local_keycloak_is_allowed_only_through_the_gated_exception(tmp_path, monkeypatch):
    import asyncio

    import pytest
    from fastapi import HTTPException

    from backend.identity.browser_auth import Settings, check_issuer
    ca = _local_ca(tmp_path)
    for name in ("SENTINEL_TRANSPORT_PROFILE", "SENTINEL_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SENTINEL_LOCAL_IDP_ENABLED", "1")
    monkeypatch.setenv("SENTINEL_LOCAL_IDP_TLS_CA", str(ca))
    settings = Settings.from_environment(_bff_env(tmp_path, SENTINEL_LOCAL_IDP_TLS_CA=str(ca)))
    assert settings.local_idp is True
    asyncio.run(check_issuer(settings))  # loopback Keycloak accepted, no public-address lookup

    # Without the explicit switch the public-address (SSRF) protection stays in force.
    monkeypatch.setenv("SENTINEL_LOCAL_IDP_ENABLED", "0")
    guarded = Settings.from_environment(_bff_env(tmp_path))
    assert guarded.local_idp is False

    async def loopback(_host):
        raise ValueError("Provider JWKS host resolves to a non-public address")
    monkeypatch.setattr("backend.identity.browser_auth._public_addresses", loopback)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(check_issuer(guarded))
    assert refused.value.status_code == 503

    # The exception never applies in production or to any other issuer.
    monkeypatch.setenv("SENTINEL_LOCAL_IDP_ENABLED", "1")
    monkeypatch.setenv("SENTINEL_ENV", "production")
    with pytest.raises(ValueError):
        Settings.from_environment(_bff_env(tmp_path))
    monkeypatch.setenv("SENTINEL_ENV", "development")
    other = Settings.from_environment(_bff_env(tmp_path, SENTINEL_BFF_ISSUER="https://idp.example.com/realms/x"))
    assert other.local_idp is False
