"""HTTP endpoints for tenant threat intelligence (W2.1)."""
from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission
from backend.threat_intel import service
from backend.threat_intel.indicators import TYPES

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/threat-intel", tags=["threat intelligence"])

IndicatorType = Literal["ip", "domain", "url", "sha256", "sha1", "md5"]
assert set(IndicatorType.__args__) == set(TYPES)


class IndicatorIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    type: IndicatorType
    value: str = Field(min_length=1, max_length=2048)
    verdict: Literal["malicious", "suspicious"] = "malicious"
    confidence: int = Field(default=70, ge=0, le=100)
    tags: list[str] = Field(default_factory=list, max_length=16)


class ImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=64)
    ttl_days: int = Field(default=service.DEFAULT_TTL_DAYS, ge=1, le=365)
    indicators: list[IndicatorIn] = Field(default_factory=list, max_length=service.MAX_IMPORT)
    misp_event: dict[str, Any] | None = None


class RevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=200)


def _call(function, tenant_id, request, principal, **kwargs):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    request_id = request.headers.get("X-Request-ID")
    if not request_id or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    try:
        return function(principal=principal, request_id=request_id,
                        source_ip=request.client.host if request.client else None, **kwargs)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


def _read(function, tenant_id, principal, **kwargs):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        return function(principal=principal, **kwargs)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/summary")
async def get_summary(tenant_id: str,
                      principal: Principal = Depends(require_permission("threat_intel:read"))):
    return _read(service.summary, tenant_id, principal)


@router.get("/indicators")
async def list_indicators(
    tenant_id: str,
    type: IndicatorType | None = Query(default=None),
    q: str | None = Query(default=None, min_length=1, max_length=200),
    status: Literal["active", "revoked"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_permission("threat_intel:read")),
):
    return _read(service.list_indicators, tenant_id, principal, indicator_type=type,
                 query=q, status=status, limit=limit, offset=offset)


@router.post("/indicators/import", status_code=201)
async def import_indicators(tenant_id: str, payload: ImportRequest, request: Request,
                            principal: Principal = Depends(require_permission("threat_intel:manage"))):
    items = [item.model_dump() for item in payload.indicators]
    skipped = 0
    if payload.misp_event is not None:
        misp, skipped = service.misp_items(payload.misp_event)
        items.extend(misp)
    if not items:
        raise HTTPException(status_code=422, detail="no indicators supplied")
    result = _call(service.import_indicators, tenant_id, request, principal,
                   source=payload.source, items=items, ttl_days=payload.ttl_days)
    return {**result, "skipped_non_indicator_attributes": skipped}


@router.post("/indicators/{indicator_id}/revoke")
async def revoke_indicator(tenant_id: str, payload: RevokeRequest, request: Request,
                           indicator_id: str = Path(pattern=r"^tin_[0-9a-f]{32}$"),
                           principal: Principal = Depends(require_permission("threat_intel:manage"))):
    return _call(service.revoke_indicator, tenant_id, request, principal,
                 indicator_id_value=indicator_id, reason=payload.reason)


# Plain def: the download may take seconds, so FastAPI runs it in a worker thread.
@router.post("/feeds/{feed_id}/sync")
def sync_feed(tenant_id: str, request: Request,
              feed_id: str = Path(pattern=r"^[a-z0-9_]{1,64}$"),
              principal: Principal = Depends(require_permission("threat_intel:manage"))):
    return _call(service.sync_feed, tenant_id, request, principal, feed_id=feed_id)
