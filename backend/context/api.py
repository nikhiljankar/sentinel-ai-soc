"""HTTP endpoints: Key facts for one event or alert (H2). Read-only, tenant-scoped, audited."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Path, Request

from backend.context import service
from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/context", tags=["analyst context"])
_ID = r"^[A-Za-z0-9_.:-]{1,200}$"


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


@router.get("/events/{event_id}")
def event_context(tenant_id: str, request: Request, event_id: str = Path(pattern=_ID),
                  principal: Principal = Depends(require_permission("events:read"))):
    return _call(service.event_context, tenant_id, request, principal, event_id=event_id)


@router.get("/alerts/{alert_id}")
def alert_context(tenant_id: str, request: Request, alert_id: str = Path(pattern=_ID),
                  principal: Principal = Depends(require_permission("alerts:read"))):
    return _call(service.alert_context, tenant_id, request, principal, alert_id=alert_id)
