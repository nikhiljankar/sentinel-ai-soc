"""HTTP endpoint: network overview (Network Security domain). Read-only, tenant-scoped, audited."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission
from backend.network import service

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/network", tags=["network security"])


@router.get("/overview")
def overview(tenant_id: str, request: Request, hours: int = Query(24),
             principal: Principal = Depends(require_permission("events:read"))):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    request_id = request.headers.get("X-Request-ID")
    if not request_id or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    try:
        return service.network_overview(principal=principal, hours=hours, request_id=request_id,
                                        source_ip=request.client.host if request.client else None)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
