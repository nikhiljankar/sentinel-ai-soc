"""HTTP surface for tenant-scoped correlation rules, groups and membership.

All endpoints are scoped to the caller's authenticated tenant. Read operations
require ``correlation:read``; mutation operations require ``correlation:manage``.
Correlation never creates Findings, Alerts, Cases or Incidents.
"""
import sqlite3
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from backend.correlation import service
from backend.database.connection import get_connection, transaction
from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/correlation", tags=["correlation"])


def _request_id(request):
    supplied = request.headers.get("X-Request-ID")
    if supplied and len(supplied) <= 200 and not any(ord(c) < 32 for c in supplied):
        return supplied
    return "req_" + uuid.uuid4().hex


def _audit_denied_tenant_scope(request, principal):
    connection = get_connection()
    try:
        with transaction(connection):
            connection.execute(
                """INSERT INTO audit_events
                   (tenant_id,id,actor_type,actor_id,action,resource_type,resource_id,
                    request_id,source_ip,outcome,reason)
                   VALUES(?,?,'user',?,'authorization.denied','api_route',?,?,?,'denied',?)""",
                (principal.tenant_id, "aud_" + uuid.uuid4().hex, principal.user_id,
                 request.url.path, _request_id(request),
                 request.client.host if request.client else None,
                 "tenant_scope_mismatch"),
            )
    finally:
        connection.close()


def _tenant_permission(permission):
    base = require_permission(permission)

    async def dependency(tenant_id: str, request: Request,
                         principal: Principal = Depends(base)):
        if principal.tenant_id != tenant_id:
            _audit_denied_tenant_scope(request, principal)
            raise HTTPException(status_code=404, detail="Tenant not found")
        return principal
    return dependency


def _service_call(callable_, **kwargs):
    try:
        return callable_(**kwargs)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


def _metadata(request: Request):
    return {
        "request_id": _request_id(request),
        "source_ip": request.client.host if request.client else None,
    }


MAX_VERSION = 2_147_483_647  # fits a 32-bit database integer


def _write(service_fn, **kwargs):
    """Run a mutating service call in its own connection/transaction.

    Invalid client input must never surface as a 500: rule validation errors become
    422 and a duplicate version 409 (found by the OWASP ZAP scan, H1).
    """
    connection = get_connection()
    try:
        with transaction(connection):
            return service_fn(connection, **kwargs)
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        message = str(exc)[:200] if isinstance(exc, ValueError) else "configuration is incomplete or malformed"
        raise EventServiceError(422, f"Invalid correlation rule: {message}") from exc
    except sqlite3.IntegrityError as exc:
        raise EventServiceError(409, "This rule version conflicts with an existing one") from exc
    finally:
        connection.close()


class RuleVersionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    version: int = Field(ge=1, le=MAX_VERSION)
    configuration: dict
    status: str = Field(default="draft", min_length=1, max_length=32)


class RuleVersionPublish(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=1, le=MAX_VERSION)


class GroupClose(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=1000)


@router.get("/rules")
async def list_rules(
    tenant_id: str,
    request: Request,
    include_versions: bool = Query(default=False),
    principal: Principal = Depends(_tenant_permission("correlation:read")),
):
    rules = _service_call(
        service.list_rules, tenant_id=principal.tenant_id,
        include_versions=include_versions,
    )
    return {"rules": rules}


@router.post("/rules/versions", status_code=status.HTTP_201_CREATED)
async def create_rule_version(
    tenant_id: str,
    payload: RuleVersionCreate,
    request: Request,
    principal: Principal = Depends(_tenant_permission("correlation:manage")),
):
    try:
        return _write(
            service.create_rule_version,
            tenant_id=principal.tenant_id,
            rule_id=payload.rule_id,
            name=payload.name,
            description=payload.description,
            version=payload.version,
            configuration=payload.configuration,
            status=payload.status,
            created_by=principal.user_id,
        )
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/rules/{rule_id}/publish")
async def publish_rule_version(
    tenant_id: str,
    rule_id: str,
    payload: RuleVersionPublish,
    request: Request,
    principal: Principal = Depends(_tenant_permission("correlation:manage")),
):
    try:
        return _write(
            service.publish_rule_version,
            tenant_id=principal.tenant_id,
            rule_id=rule_id,
            version=payload.version,
            actor_id=principal.user_id,
        )
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/rules/{rule_id}/enable")
async def enable_rule(
    tenant_id: str,
    rule_id: str,
    request: Request,
    principal: Principal = Depends(_tenant_permission("correlation:manage")),
):
    try:
        return _write(
            service.enable_rule,
            tenant_id=principal.tenant_id,
            rule_id=rule_id,
            actor_id=principal.user_id,
        )
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/rules/{rule_id}/disable")
async def disable_rule(
    tenant_id: str,
    rule_id: str,
    request: Request,
    principal: Principal = Depends(_tenant_permission("correlation:manage")),
):
    try:
        return _write(
            service.disable_rule,
            tenant_id=principal.tenant_id,
            rule_id=rule_id,
            actor_id=principal.user_id,
        )
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/rules/{rule_id}")
async def get_rule(
    tenant_id: str,
    rule_id: str,
    request: Request,
    version: int | None = Query(default=None, ge=1, le=MAX_VERSION),
    principal: Principal = Depends(_tenant_permission("correlation:read")),
):
    rule = _service_call(
        service.get_rule, tenant_id=principal.tenant_id, rule_id=rule_id, version=version,
    )
    if rule is None:
        raise HTTPException(status_code=404, detail="Correlation rule not found")
    return rule


@router.get("/groups")
async def list_groups(
    tenant_id: str,
    request: Request,
    rule_id: str | None = Query(default=None, min_length=1, max_length=200),
    status: str | None = Query(default=None, min_length=1, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
    principal: Principal = Depends(_tenant_permission("correlation:read")),
):
    groups = _service_call(
        service.list_groups, tenant_id=principal.tenant_id, rule_id=rule_id,
        status=status, limit=limit, offset=offset,
        actor_id=principal.user_id, **_metadata(request),
    )
    return {"count": len(groups), "groups": groups}


@router.get("/groups/{group_id}")
async def get_group(
    tenant_id: str,
    group_id: str,
    request: Request,
    principal: Principal = Depends(_tenant_permission("correlation:read")),
):
    group = _service_call(
        service.get_group, tenant_id=principal.tenant_id, group_id=group_id,
        actor_id=principal.user_id, **_metadata(request),
    )
    if group is None:
        raise HTTPException(status_code=404, detail="Correlation group not found")
    return group


@router.get("/groups/{group_id}/members")
async def list_members(
    tenant_id: str,
    group_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
    principal: Principal = Depends(_tenant_permission("correlation:read")),
):
    members = _service_call(
        service.list_members, tenant_id=principal.tenant_id, group_id=group_id,
        limit=limit, offset=offset,
        actor_id=principal.user_id, **_metadata(request),
    )
    return {"count": len(members), "members": members}


@router.post("/groups/{group_id}/close")
async def close_group(
    tenant_id: str,
    group_id: str,
    payload: GroupClose,
    request: Request,
    principal: Principal = Depends(_tenant_permission("correlation:manage")),
):
    try:
        return _write(
            service.close_group,
            tenant_id=principal.tenant_id,
            group_id=group_id,
            actor_id=principal.user_id,
            reason=payload.reason,
        )
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
