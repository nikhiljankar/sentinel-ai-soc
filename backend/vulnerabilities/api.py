"""HTTP endpoints for tenant vulnerability management (W2.2)."""
from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission
from backend.vulnerabilities import service

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/vulnerabilities", tags=["vulnerabilities"])

Severity = Literal["critical", "high", "medium", "low", "unknown"]


class ImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:-]+$")
    scanner: Literal["trivy"] = "trivy"
    report: dict[str, Any]


def _context(tenant_id, request, principal):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    request_id = request.headers.get("X-Request-ID")
    if not request_id or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    return {"request_id": request_id, "source_ip": request.client.host if request.client else None}


def _run(function, **kwargs):
    try:
        return function(**kwargs)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


def _same_tenant(tenant_id, principal):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")


@router.get("/summary")
async def get_summary(tenant_id: str,
                      principal: Principal = Depends(require_permission("vulnerabilities:read"))):
    _same_tenant(tenant_id, principal)
    return _run(service.summary, principal=principal)


@router.get("")
async def list_findings(
    tenant_id: str,
    severity: Severity | None = Query(default=None),
    kev: bool = Query(default=False),
    status: Literal["open", "fixed"] | None = Query(default="open"),
    asset_id: str | None = Query(default=None, max_length=100),
    q: str | None = Query(default=None, min_length=1, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_permission("vulnerabilities:read")),
):
    _same_tenant(tenant_id, principal)
    return _run(service.list_findings, principal=principal, severity=severity, kev_only=kev,
                status=status, asset_id=asset_id, query=q, limit=limit, offset=offset)


@router.get("/assets")
async def asset_risk(tenant_id: str, limit: int = Query(default=50, ge=1, le=200),
                     principal: Principal = Depends(require_permission("vulnerabilities:read"))):
    _same_tenant(tenant_id, principal)
    return _run(service.asset_risk, principal=principal, limit=limit)


@router.post("/import", status_code=201)
async def import_scan(tenant_id: str, payload: ImportRequest, request: Request,
                      principal: Principal = Depends(require_permission("vulnerabilities:manage"))):
    context = _context(tenant_id, request, principal)
    return _run(service.import_scan, principal=principal, asset_id=payload.asset_id,
                scanner=payload.scanner, report=payload.report, **context)


# Plain def: the download may take seconds, so FastAPI runs it in a worker thread.
@router.post("/kev/sync")
def sync_kev(tenant_id: str, request: Request,
             principal: Principal = Depends(require_permission("vulnerabilities:manage"))):
    context = _context(tenant_id, request, principal)
    return _run(service.sync_kev, principal=principal, **context)
