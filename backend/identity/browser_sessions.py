"""Bounded process-local browser sessions; bearer tokens never enter cookies."""
from dataclasses import dataclass, field
import hmac
import secrets
from threading import Lock
import time

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

from backend.database.connection import reset_current_tenant, set_current_tenant

COOKIE = '__Host-sentinel-session'
MAX_SESSIONS = 1024
MAX_LIFETIME = 900
IDLE_LIFETIME = 300
_sessions = {}
_lock = Lock()


@dataclass(frozen=True)
class BrowserSession:
    access_token: str = field(repr=False)
    tenant_id: str
    csrf: str = field(repr=False)
    expires_at: float


def validate_session(access_token, lifetime):
    if not isinstance(access_token, str) or not access_token or len(access_token) > 16384:
        raise ValueError('Invalid browser session token')
    if type(lifetime) not in (int, float) or not 0 < lifetime <= 86400:
        raise ValueError('Invalid browser session lifetime')


def create(access_token, tenant_id, lifetime):
    validate_session(access_token, lifetime)
    now = time.monotonic()
    with _lock:
        for key, session in list(_sessions.items()):
            if session.expires_at <= now:
                del _sessions[key]
        if len(_sessions) >= MAX_SESSIONS:
            raise RuntimeError('Browser session capacity reached')
        key = secrets.token_urlsafe(32)
        session = BrowserSession(access_token, tenant_id, secrets.token_urlsafe(32),
                                 now + min(lifetime, MAX_LIFETIME))
        _sessions[key] = session
    return key, session


def get(key):
    if not isinstance(key, str) or len(key) > 128:
        return None
    with _lock:
        session = _sessions.get(key)
        if session is not None and session.expires_at <= time.monotonic():
            del _sessions[key]
            return None
        return session


def remove(key):
    if isinstance(key, str):
        with _lock:
            _sessions.pop(key, None)


async def _store_call(request, operation, local, *args):
    settings = getattr(request.app.state, 'browser_auth_settings', None)
    store = getattr(settings, 'session_store', None)
    if store is None:
        return local(*args)
    try:
        tenant_context = set_current_tenant(None)
        try:
            return await run_in_threadpool(getattr(store, operation), *args)
        finally:
            reset_current_tenant(tenant_context)
    except Exception as exc:
        raise HTTPException(503, 'Browser session store unavailable') from exc


async def issue(request, access_token, tenant_id, lifetime):
    old_key = request.cookies.get(COOKIE)

    def local(token, tenant, ttl, previous):
        session = create(token, tenant, ttl)
        remove(previous)
        return session

    return await _store_call(request, 'create', local, access_token, tenant_id, lifetime, old_key)


async def revoke(request):
    await _store_call(request, 'remove', remove, request.cookies.get(COOKIE))


async def require(request: Request, origin: str):
    session = await _store_call(request, 'get', get, request.cookies.get(COOKIE))
    if session is None:
        raise HTTPException(401, 'Browser session unavailable')
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        csrf = request.headers.get('X-CSRF-Token', '')
        if (request.headers.get('Origin') != origin or len(csrf) > 128 or not csrf.isascii()
                or not hmac.compare_digest(csrf, session.csrf)):
            raise HTTPException(403, 'Browser request rejected')
    return session
