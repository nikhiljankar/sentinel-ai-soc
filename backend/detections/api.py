"""HTTP surface for tenant-scoped detection alerts and the rule catalog.

Alert results are always scoped to the caller's own tenant; cross-tenant
access is audited against the caller's tenant and answered with 404. Rule
definitions are platform constants and identical for every tenant, so the
catalog endpoint exposes no tenant-owned data.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.detections import service
from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission

router = APIRouter(tags=["detection alerts"])


def _request_id(request):
    supplied = request.headers.get("X-Request-ID")
    if supplied and len(supplied) <= 200 and not any(ord(c) < 32 for c in supplied):
        return supplied
    return "req_" + uuid.uuid4().hex


def _audit_denied_tenant_scope(request, principal):
    from backend.database.connection import get_connection, transaction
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


class AlertReason(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def reason_not_blank(cls, value):
        if not value.strip():
            raise ValueError("reason must not be blank")
        return value


class AlertTransition(AlertReason):
    pass


def _metadata(request: Request):
    return {
        "request_id": _request_id(request),
        "source_ip": request.client.host if request.client else None,
    }


@router.get("/api/v1/tenants/{tenant_id}/alerts")
async def get_alerts(
    tenant_id: str,
    request: Request,
    status_filter: str | None = Query(default=None, alias="status", min_length=1, max_length=64),
    severity: str | None = Query(default=None, min_length=1, max_length=64),
    rule_id: str | None = Query(default=None, min_length=1, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(_tenant_permission("alerts:read")),
):
    alerts = _service_call(
        service.list_alerts, tenant_id=principal.tenant_id, status=status_filter,
        severity=severity, rule_id=rule_id, limit=limit, offset=offset,
        actor_id=principal.user_id, **_metadata(request),
    )
    return {"count": len(alerts), "alerts": alerts}


@router.get("/api/v1/tenants/{tenant_id}/alerts/{alert_id}")
async def get_one_alert(
    tenant_id: str, alert_id: str, request: Request,
    principal: Principal = Depends(_tenant_permission("alerts:read")),
):
    alert = _service_call(
        service.get_alert, tenant_id=principal.tenant_id, alert_id=alert_id,
        actor_id=principal.user_id, **_metadata(request),
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.post("/api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge", status_code=200)
async def acknowledge_alert(
    tenant_id: str, alert_id: str, payload: AlertTransition, request: Request,
    principal: Principal = Depends(_tenant_permission("alerts:manage")),
):
    return _service_call(
        service.transition_alert, tenant_id=principal.tenant_id, alert_id=alert_id,
        to_status="acknowledged", actor_id=principal.user_id, reason=payload.reason,
        **_metadata(request),
    )


@router.post("/api/v1/tenants/{tenant_id}/alerts/{alert_id}/resolve", status_code=200)
async def resolve_alert(
    tenant_id: str, alert_id: str, payload: AlertTransition, request: Request,
    principal: Principal = Depends(_tenant_permission("alerts:manage")),
):
    return _service_call(
        service.transition_alert, tenant_id=principal.tenant_id, alert_id=alert_id,
        to_status="resolved", actor_id=principal.user_id, reason=payload.reason,
        **_metadata(request),
    )


@router.post("/api/v1/tenants/{tenant_id}/alerts/{alert_id}/reopen", status_code=200)
async def reopen_alert(
    tenant_id: str, alert_id: str, payload: AlertTransition, request: Request,
    principal: Principal = Depends(_tenant_permission("alerts:manage")),
):
    return _service_call(
        service.transition_alert, tenant_id=principal.tenant_id, alert_id=alert_id,
        to_status="new", actor_id=principal.user_id, reason=payload.reason,
        **_metadata(request),
    )


@router.put("/api/v1/tenants/{tenant_id}/alerts/{alert_id}/findings/{finding_id}",
            dependencies=[Depends(require_permission("findings:read"))])
async def put_alert_finding(
    tenant_id: str, payload: AlertReason, request: Request,
    alert_id: str = Path(min_length=1, max_length=128),
    finding_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(_tenant_permission("alerts:manage")),
):
    return _service_call(
        service.add_supporting_finding, principal=principal, alert_id=alert_id,
        finding_id=finding_id, reason=payload.reason, **_metadata(request),
    )


@router.get("/api/v1/tenants/{tenant_id}/alerts/{alert_id}/history")
async def get_alert_history(
    tenant_id: str, alert_id: str, request: Request,
    principal: Principal = Depends(_tenant_permission("alerts:read")),
):
    return {"transitions": _service_call(
        service.list_alert_history, tenant_id=principal.tenant_id, alert_id=alert_id,
        actor_id=principal.user_id, **_metadata(request),
    )}


@router.get("/api/v1/tenants/{tenant_id}/detection-rules")
async def get_detection_rules(
    tenant_id: str,
    principal: Principal = Depends(_tenant_permission("alerts:read")),
):
    return {"engine": "sentinel-detection-engine/1", "rules": service.rule_catalog()}


@router.get("/api/v1/tenants/{tenant_id}/detection-coverage")
async def get_detection_coverage(
    tenant_id: str, request: Request, days: int = Query(30),
    principal: Principal = Depends(_tenant_permission("alerts:read")),
):
    return _service_call(
        service.detection_coverage, tenant_id=principal.tenant_id, permissions=principal.permissions, days=days,
        actor_id=principal.user_id, **_metadata(request),
    )
