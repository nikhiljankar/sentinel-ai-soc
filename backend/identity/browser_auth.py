"""Opt-in Keycloak BFF: PKCE login and opaque, server-side browser sessions."""
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials

from backend.identity import browser_sessions
from backend.identity.auth import (
    _local_dev_jwks,
    _public_addresses,
    _untrusted_claims,
    get_principal,
    validate_provider_configuration,
)
from backend.security.transport import deployment_transport, identity_tls_context

router = APIRouter(prefix='/api/v1/browser-auth', tags=['browser authentication'])
_TENANT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')


@dataclass(frozen=True)
class Settings:
    issuer: str
    client_id: str
    client_secret: str = field(repr=False)
    origin: str
    session_key: str = field(repr=False)
    tls_context: object | None = field(default=None, repr=False)
    session_store: object | None = field(default=None, repr=False)
    local_idp: bool = False

    @classmethod
    def from_environment(cls, env):
        issuer = env['SENTINEL_BFF_ISSUER'].rstrip('/')
        client_id = env['SENTINEL_BFF_CLIENT_ID']
        origin = env['SENTINEL_BFF_PUBLIC_ORIGIN'].rstrip('/')
        validate_provider_configuration(issuer, issuer + '/protocol/openid-connect/certs', client_id)
        parts = urlsplit(origin)
        if (parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.password is not None
                or parts.path or parts.query or parts.fragment or parts.port not in (None, 443)):
            raise ValueError('Browser authentication requires an HTTPS origin')
        if not re.fullmatch(r'[A-Za-z0-9._:-]{1,200}', client_id):
            raise ValueError('Invalid browser client identifier')
        secret = Path(env['SENTINEL_BFF_CLIENT_SECRET_FILE']).read_text().strip()
        signing = Path(env['SENTINEL_BFF_SESSION_KEY_FILE']).read_text().strip()
        if not 16 <= len(secret) <= 512 or not 32 <= len(signing) <= 512:
            raise ValueError('Browser authentication secrets are invalid')
        # The fixed local development Keycloak (sentinel-idp.test) resolves to a loopback
        # address. It is allowed only through the same narrow exception as its JWKS:
        # SENTINEL_LOCAL_IDP_ENABLED=1, development, never deployment transport, and a
        # dedicated CA that is the ONLY trust anchor for these connections.
        local_idp = _local_dev_jwks(issuer + '/protocol/openid-connect/certs')
        if local_idp:
            context = ssl.create_default_context(cafile=env['SENTINEL_LOCAL_IDP_TLS_CA'])
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        else:
            context = identity_tls_context(env)
        from backend.identity.postgres_sessions import PostgresBrowserSessions
        store = PostgresBrowserSessions.from_environment(env) if (
            deployment_transport(env) or env.get("SENTINEL_BFF_POSTGRES_DSN_FILE")
        ) else None
        return cls(issuer, client_id, secret, origin, signing, context, store, local_idp)


def client_for(settings):
    oauth = OAuth()
    return oauth.register(
        'sentinel', client_id=settings.client_id, client_secret=settings.client_secret,
        authorize_url=settings.issuer + '/protocol/openid-connect/auth',
        access_token_url=settings.issuer + '/protocol/openid-connect/token',
        issuer=settings.issuer, jwks_uri=settings.issuer + '/protocol/openid-connect/certs',
        id_token_signing_alg_values_supported=['RS256'],
        client_kwargs={'scope': 'openid profile', 'code_challenge_method': 'S256',
                       'verify': settings.tls_context or identity_tls_context(),
                       'trust_env': False, 'follow_redirects': False, 'timeout': 7.0},
    )


def config(request):
    settings = getattr(request.app.state, 'browser_auth_settings', None)
    if settings is None:
        raise HTTPException(404, 'Browser authentication is unavailable')
    return settings


async def check_issuer(settings):
    if settings.local_idp:
        return  # loopback by design; gated in Settings.from_environment
    try:
        await _public_addresses(urlsplit(settings.issuer).hostname)
    except Exception as exc:
        raise HTTPException(503, 'Identity provider unavailable') from exc


@router.get('/status')
async def status(request: Request, response: Response):
    config(request)
    response.headers['Cache-Control'] = 'no-store'
    return {'enabled': True}


@router.get('/start')
async def start(request: Request, tenant: str = Query(min_length=1, max_length=128)):
    settings = config(request)
    if not _TENANT.fullmatch(tenant):
        raise HTTPException(400, 'Invalid tenant')
    await check_issuer(settings)
    request.session.clear()
    request.session['bff_tenant'] = tenant
    try:
        response = await client_for(settings).authorize_redirect(request, settings.origin + '/api/v1/browser-auth/callback')
        response.headers['Cache-Control'] = 'no-store'
        return response
    except Exception as exc:
        raise HTTPException(503, 'Identity provider unavailable') from exc


@router.get('/callback')
async def callback(request: Request):
    settings = config(request)
    tenant = request.session.get('bff_tenant')
    if not isinstance(tenant, str) or not _TENANT.fullmatch(tenant):
        raise HTTPException(400, 'Login session unavailable')
    await check_issuer(settings)
    try:
        token = await client_for(settings).authorize_access_token(request, leeway=30)
        access = token['access_token']
        claims = token['userinfo']
        issuer, subject = _untrusted_claims(access)
        if issuer != settings.issuer or claims.get('sub') != subject:
            raise ValueError('Identity mismatch')
        principal = await get_principal(request, HTTPAuthorizationCredentials(scheme='Bearer', credentials=access), tenant)
        if principal.tenant_id != tenant:
            raise ValueError('Tenant mismatch')
        key, _ = await browser_sessions.issue(request, access, tenant, token['expires_in'])
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(401, 'Browser login failed') from exc
    request.session.clear()
    response = RedirectResponse(settings.origin + '/#security-operations', status_code=303)
    response.set_cookie(browser_sessions.COOKIE, key, max_age=int(min(token['expires_in'], browser_sessions.MAX_LIFETIME)),
                        secure=True, httponly=True, samesite='lax', path='/')
    response.headers['Cache-Control'] = 'no-store'
    return response


@router.get('/session')
async def session_info(request: Request, response: Response, principal=Depends(get_principal)):
    settings = config(request)
    session = await browser_sessions.require(request, settings.origin)
    if principal.tenant_id != session.tenant_id:
        raise HTTPException(403, 'Browser request rejected')
    response.headers['Cache-Control'] = 'no-store'
    return {'user_id': principal.user_id, 'tenant_id': principal.tenant_id,
            'permissions': sorted(principal.permissions), 'csrf_token': session.csrf}


@router.post('/logout')
async def logout(request: Request):
    settings = config(request)
    await browser_sessions.require(request, settings.origin)
    await browser_sessions.revoke(request)
    response = JSONResponse({'signed_out': True})
    response.delete_cookie(browser_sessions.COOKIE, secure=True, httponly=True, samesite='lax', path='/')
    response.headers['Cache-Control'] = 'no-store'
    return response
