import os
import re
import uuid
from contextlib import asynccontextmanager, closing

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from backend.ai.api import router as ai_router
from backend.ai.body_limit import AIRequestSizeLimitMiddleware
from backend.assets import repository as asset_repository
from backend.assets.service import (
    create_asset,
    create_relationship,
    import_legacy_asset,
    patch_asset,
    retire_asset,
)
from backend.response.api import router as response_router
from backend.analyst_search.api import router as analyst_search_router
from backend.analyst_search import readiness as analyst_search_readiness
from backend.configuration.api import router as configuration_router
from backend.cases.api import router as cases_router
from backend.correlation.api import router as correlation_router
from backend.database.connection import get_connection, get_database_backend
from backend.detections.api import router as detections_router
from backend.events.api import router as events_router
from backend.findings.api import router as findings_router
from backend.identity.auth import Principal, get_principal, require_permission
from backend.models.asset import (
    AssetCreate,
    AssetCreateRequest,
    AssetPatchRequest,
    RelationshipCreate,
)
from backend.core.security_headers import SecurityHeadersMiddleware, api_docs_enabled
from backend.threat_intel.api import router as threat_intel_router
from backend.vulnerabilities.api import router as vulnerabilities_router
from backend.context.api import router as context_router
from backend.network.api import router as network_router
from backend.detections.tuning_api import router as tuning_router
from backend.tenants.service import (
    add_member,
    create_tenant,
    list_members,
    list_tenants,
    revoke_role_grant,
)
from backend.database.connection import reset_current_tenant, set_current_tenant


class TenantContextMiddleware:
    """Reset tenant context after every ASGI request, including failures/cancellation."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = set_current_tenant(None)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_current_tenant(token)


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


_docs = api_docs_enabled(os.environ)
app = FastAPI(title="SENTINEL AI", description="AI-powered Cybersecurity Platform",
              version="0.2.0", lifespan=lifespan,
              docs_url="/docs" if _docs else None, redoc_url="/redoc" if _docs else None,
              openapi_url="/openapi.json" if _docs else None)
app.add_middleware(AIRequestSizeLimitMiddleware)
app.add_middleware(TenantContextMiddleware)
if os.environ.get('SENTINEL_BFF_ENABLED', '0') == '1':
    from starlette.middleware.sessions import SessionMiddleware
    from backend.identity import browser_auth

    browser_settings = browser_auth.Settings.from_environment(os.environ)
    app.state.browser_auth_settings = browser_settings
    app.add_middleware(SessionMiddleware, secret_key=browser_settings.session_key,
                       session_cookie='__Host-sentinel-oidc', max_age=300,
                       same_site='lax', https_only=True, path='/')
    app.include_router(browser_auth.router)
elif os.environ.get('SENTINEL_BFF_ENABLED', '0') != '0':
    raise RuntimeError('Invalid browser authentication configuration')
app.add_middleware(SecurityHeadersMiddleware)  # outermost: also covers error responses
app.include_router(ai_router)
app.include_router(events_router)
app.include_router(analyst_search_router)
app.include_router(detections_router)
app.include_router(correlation_router)
app.include_router(findings_router)
app.include_router(cases_router)
app.include_router(configuration_router)
app.include_router(response_router)
app.include_router(threat_intel_router)
app.include_router(vulnerabilities_router)
app.include_router(network_router)
app.include_router(context_router)
app.include_router(tuning_router)


def scoped_permission(permission):
    base = require_permission(permission)

    async def dependency(tenant_id: str, principal: Principal = Depends(base)):
        if principal.tenant_id != tenant_id:
            raise HTTPException(status_code=404, detail="Tenant not found")
        return principal

    return dependency


def request_metadata(request: Request):
    request_id = request.headers.get("X-Request-ID")
    if request_id is None or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    return {
        "request_id": request_id,
        "source_ip": request.client.host if request.client else None,
    }


@app.get("/")
async def home():
    return {"message": "Welcome to SENTINEL AI", "status": "Backend is running", "version": "0.2.0"}


@app.get("/health")
async def health_check():
    return {"status": "healthy", "application": "SENTINEL AI", "version": "0.2.0"}


@app.get("/health/live")
async def health_live():
    return {"status": "alive"}


@app.get("/health/ready")
async def health_ready():
    try:
        with closing(get_connection()) as connection:
            connection.execute("SELECT 1").fetchone()
            backend = get_database_backend()
            if backend.name != "postgresql":
                result = {"status": "ready", "database": "ok"}
            else:
                database, user = connection.execute("SELECT current_database(),current_user").fetchone()
                result = {"status": "ready", "database": "ok", "backend": backend.name,
                          "database_name": database, "database_user": user}
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    try:
        if await run_in_threadpool(analyst_search_readiness.check):
            result["search"] = "ok"
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Search unavailable") from exc
    return result


@app.get("/ready")
async def ready_alias():
    return await health_ready()


@app.get("/api/v1/me")
async def whoami(principal: Principal = Depends(get_principal)):
    return {"user_id": principal.user_id, "tenant_id": principal.tenant_id,
            "permissions": sorted(principal.permissions)}


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=200)


class MemberCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider_connection_id: str | None = Field(default=None, min_length=1, max_length=200)
    # Kept temporarily for clients using the old payload; it is checked against
    # the selected tenant provider and is never used to resolve an identity.
    issuer: str | None = Field(default=None, min_length=1, max_length=1000)
    subject: str = Field(min_length=1, max_length=500)
    email: str | None = Field(default=None, max_length=320)
    display_name: str | None = Field(default=None, max_length=200)
    role: str = Field(default="read_only", min_length=2, max_length=64)


class GrantRevocation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=500)


@app.get("/api/v1/tenants")
async def get_tenants(principal: Principal = Depends(get_principal)):
    return {"tenants": list_tenants(principal.user_id)}


@app.post("/api/v1/tenants", status_code=status.HTTP_201_CREATED)
async def post_tenant(payload: TenantCreate, request: Request,
                principal: Principal = Depends(require_permission("tenant:manage"))):
    return create_tenant(principal, payload.name, **request_metadata(request))


@app.get("/api/v1/tenants/{tenant_id}/members")
async def get_members(tenant_id: str, principal: Principal = Depends(scoped_permission("members:read"))):
    return {"members": list_members(principal.tenant_id)}


@app.post("/api/v1/tenants/{tenant_id}/members", status_code=status.HTTP_201_CREATED)
async def post_member(tenant_id: str, payload: MemberCreate, request: Request,
                principal: Principal = Depends(scoped_permission("members:manage"))):
    if "roles:manage" not in principal.permissions:
        raise HTTPException(status_code=403, detail="Insufficient permission to assign roles")
    connection = get_connection()
    try:
        if payload.provider_connection_id:
            provider = connection.execute("SELECT id,issuer FROM provider_connections WHERE id=? AND tenant_id=? AND status='active'",
                                          (payload.provider_connection_id, principal.tenant_id)).fetchone()
        elif payload.issuer:
            provider = connection.execute("SELECT id,issuer FROM provider_connections WHERE issuer=? AND tenant_id=? AND status='active'",
                                          (payload.issuer, principal.tenant_id)).fetchone()
        else:
            provider = None
    finally:
        connection.close()
    if provider is None or (payload.issuer is not None and payload.issuer != provider["issuer"]):
        raise HTTPException(status_code=422, detail="An active tenant identity provider is required")
    return add_member(principal.user_id, tenant_id, provider_connection_id=provider["id"], subject=payload.subject,
                      email=payload.email, display_name=payload.display_name, role_name=payload.role,
                      **request_metadata(request))


@app.post("/api/v1/tenants/{tenant_id}/role-grants/{grant_id}/revoke", status_code=200)
async def post_revoke_role_grant(tenant_id: str, grant_id: str, payload: GrantRevocation,
                                 request: Request,
                                 principal: Principal = Depends(scoped_permission("roles:manage"))):
    return revoke_role_grant(principal.user_id, principal.tenant_id, grant_id, payload.reason,
                             **request_metadata(request))


@app.post("/api/v1/tenants/{tenant_id}/assets", status_code=status.HTTP_201_CREATED)
async def post_asset(tenant_id: str, payload: AssetCreateRequest, request: Request,
               principal: Principal = Depends(scoped_permission("assets:create"))):
    result = create_asset(tenant_id, principal.user_id, payload, **request_metadata(request))
    return result


@app.get("/api/v1/tenants/{tenant_id}/assets")
async def get_assets(tenant_id: str, asset_type: str | None = None,
               lifecycle_state: str | None = None, criticality: str | None = None,
               search: str | None = Query(default=None, max_length=200),
               limit: int = Query(default=50, ge=1, le=100), offset: int = Query(default=0, ge=0, le=100000),
               principal: Principal = Depends(scoped_permission("assets:read"))):
    rows = asset_repository.list_assets(principal.tenant_id, asset_type=asset_type,
                                        lifecycle_state=lifecycle_state, criticality=criticality,
                                        search=search, limit=limit, offset=offset)
    return {"count": len(rows), "assets": rows}


@app.get("/api/v1/tenants/{tenant_id}/assets/{asset_id}")
async def get_asset(tenant_id: str, asset_id: str,
              principal: Principal = Depends(scoped_permission("assets:read"))):
    def fetch_scoped():
        connection = get_connection()
        try:
            from backend.assets.repository import get_asset as fetch
            return fetch(connection, principal.tenant_id, asset_id)
        finally:
            connection.close()
    result = fetch_scoped()
    if result is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return result


@app.patch("/api/v1/tenants/{tenant_id}/assets/{asset_id}")
async def update_asset(tenant_id: str, asset_id: str, payload: AssetPatchRequest, request: Request,
                 if_match: str = Header(..., alias="If-Match"),
                 principal: Principal = Depends(scoped_permission("assets:update"))):
    match = re.fullmatch(r'"([1-9][0-9]*)"', if_match.strip())
    if not match:
        raise HTTPException(status_code=400, detail="If-Match must contain a quoted asset version")
    expected_version = int(match.group(1))
    if expected_version < 1:
        raise HTTPException(status_code=400, detail="Invalid asset version")
    result = patch_asset(tenant_id, principal.user_id, asset_id, payload, expected_version,
                         **request_metadata(request))
    return result


@app.post("/api/v1/tenants/{tenant_id}/assets/{asset_id}/retire")
async def post_retire_asset(tenant_id: str, asset_id: str, request: Request,
                      if_match: str = Header(..., alias="If-Match"),
                      principal: Principal = Depends(scoped_permission("assets:retire"))):
    match = re.fullmatch(r'"([1-9][0-9]*)"', if_match.strip())
    if not match:
        raise HTTPException(status_code=400, detail="If-Match must contain a quoted asset version")
    expected_version = int(match.group(1))
    return retire_asset(tenant_id, principal.user_id, asset_id, expected_version,
                        **request_metadata(request))


@app.get("/api/v1/tenants/{tenant_id}/assets/{asset_id}/relationships")
async def get_relationships(tenant_id: str, asset_id: str,
                      principal: Principal = Depends(scoped_permission("assets:read"))):
    result = asset_repository.list_asset_relationships(principal.tenant_id, asset_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return {"relationships": result}


@app.post("/api/v1/tenants/{tenant_id}/assets/{asset_id}/relationships", status_code=201)
async def post_relationship(tenant_id: str, asset_id: str, payload: RelationshipCreate, request: Request,
                      principal: Principal = Depends(scoped_permission("assets:manage_relationships"))):
    return create_relationship(tenant_id, principal.user_id, asset_id, payload,
                               **request_metadata(request))


@app.get("/api/v1/tenants/{tenant_id}/audit-events")
async def get_audit_events(tenant_id: str, limit: int = Query(default=100, ge=1, le=500),
                     offset: int = Query(default=0, ge=0, le=100000),
                     principal: Principal = Depends(scoped_permission("audit:read"))):
    events = asset_repository.list_audit_events(principal.tenant_id, limit=limit, offset=offset)
    return {"events": events}


# Legacy routes retained with their original paths and response field names.
# They now require bearer authentication and operate only in the selected tenant.
@app.post("/assets", status_code=status.HTTP_201_CREATED)
async def register_asset(asset: AssetCreate, request: Request,
                   principal: Principal = Depends(require_permission("assets:create"))):
    created = import_legacy_asset(principal.tenant_id, principal.user_id, asset,
                                  **request_metadata(request))
    return {"message": "Asset registered successfully", "asset_id": created["legacy_id"], "asset": asset}


@app.get("/assets")
async def get_legacy_assets(principal: Principal = Depends(require_permission("assets:read"))):
    stored_assets = asset_repository.list_legacy_assets(principal.tenant_id)
    return {"count": len(stored_assets), "assets": stored_assets}


@app.get("/api/v1/tenants/{tenant_id}/audit-events/{event_id}")
async def get_audit_event(tenant_id: str, event_id: str,
                    principal: Principal = Depends(scoped_permission("audit:read"))):
    def fetch_scoped():
        connection = get_connection()
        try:
            row = connection.execute("SELECT * FROM audit_events WHERE tenant_id=? AND id=?",
                                     (principal.tenant_id, event_id)).fetchone()
            return dict(row) if row else None
        finally:
            connection.close()
    result = fetch_scoped()
    if result is None:
        raise HTTPException(status_code=404, detail="Audit event not found")
    return result
