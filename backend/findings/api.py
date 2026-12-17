"""Authenticated, tenant-scoped findings read and lifecycle API."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.findings import service
from backend.identity.auth import Principal, require_permission
from backend.models.finding import (
    FindingRecord,
    FindingReopenRequest,
    FindingTransitionRecord,
    FindingTransitionRequest,
)

router = APIRouter(tags=["findings"])


def _request_id(request):
    supplied = request.headers.get("X-Request-ID")
    if supplied and len(supplied) <= 200 and not any(ord(char) < 32 for char in supplied):
        return supplied
    return "req_" + uuid.uuid4().hex


def _tenant_permission(permission):
    base = require_permission(permission)

    async def dependency(tenant_id: str, principal: Principal = Depends(base)):
        if principal.tenant_id != tenant_id:
            raise HTTPException(status_code=404, detail="Tenant not found")
        return principal

    return dependency


def _metadata(request):
    return {"request_id": _request_id(request),
            "source_ip": request.client.host if request.client else None}


def _call(function, **kwargs):
    from backend.events.errors import EventServiceError
    try:
        return function(**kwargs)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/api/v1/tenants/{tenant_id}/findings", response_model=list[FindingRecord])
async def get_findings(
    tenant_id: str,
    request: Request,
    status: str | None = Query(default=None, min_length=1, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(_tenant_permission("findings:read")),
):
    return _call(service.list_findings, principal=principal, status=status,
                 limit=limit, offset=offset, **_metadata(request))


@router.get("/api/v1/tenants/{tenant_id}/findings/{finding_id}/history",
            response_model=list[FindingTransitionRecord])
async def get_finding_history(
    tenant_id: str, finding_id: str, request: Request,
    principal: Principal = Depends(_tenant_permission("findings:read")),
):
    return _call(service.list_history, principal=principal, finding_id=finding_id,
                 **_metadata(request))


@router.get("/api/v1/tenants/{tenant_id}/findings/{finding_id}", response_model=FindingRecord)
async def get_finding(
    tenant_id: str, finding_id: str, request: Request,
    principal: Principal = Depends(_tenant_permission("findings:read")),
):
    result = _call(service.get_finding, principal=principal, finding_id=finding_id,
                   **_metadata(request))
    if result is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return result


@router.post("/api/v1/tenants/{tenant_id}/findings/{finding_id}/transitions",
             response_model=FindingRecord)
async def post_finding_transition(
    tenant_id: str, finding_id: str, payload: FindingTransitionRequest,
    request: Request,
    principal: Principal = Depends(_tenant_permission("findings:manage")),
):
    return _call(service.transition_finding, principal=principal,
                 finding_id=finding_id, to_status=payload.to_status,
                 reason=payload.reason, **_metadata(request))


@router.post("/api/v1/tenants/{tenant_id}/findings/{finding_id}/reopen",
             response_model=FindingRecord)
async def reopen_finding(
    tenant_id: str, finding_id: str, payload: FindingReopenRequest,
    request: Request,
    principal: Principal = Depends(_tenant_permission("findings:manage")),
):
    return _call(service.transition_finding, principal=principal,
                 finding_id=finding_id, to_status="active", reason=payload.reason,
                 reopen=True, **_metadata(request))
