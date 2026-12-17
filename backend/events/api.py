import re
import uuid
from asyncio import timeout
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, StrictBool

from backend.database.connection import get_connection, transaction
from backend.events.local_capacity import RETRY_AFTER_SECONDS, admit_local_event_work, local_capacity_enabled
from backend.events.outbox_archive import archive_completed
from backend.events.outbox_health import inspect_outbox_health
from backend.events.retention import (
    RetentionAuthorizationError,
    RetentionEvidenceNotFound,
    apply_retention,
    inspect_evidence_protection,
    set_legal_hold,
)
from backend.events.service import (
    MAX_BODY_BYTES,
    EventServiceError,
    get_event,
    ingest_signed_event,
    list_events,
    replay_event,
)
from backend.events.usage import inspect_usage
from backend.identity.auth import Principal, require_permission

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/events", tags=["security events"])
_CONTENT_LENGTH = re.compile(r"^[0-9]{1,12}$")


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


async def _bounded_body(request):
    content_length = request.headers.get("content-length")
    if content_length is not None:
        if not _CONTENT_LENGTH.fullmatch(content_length):
            raise HTTPException(status_code=400, detail="Invalid Content-Length")
        if int(content_length) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Security event payload exceeds the size limit")
    chunks = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Security event payload exceeds the size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _service_call(callable_, **kwargs):
    try:
        return callable_(**kwargs)
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail,
                            headers={"Retry-After": RETRY_AFTER_SECONDS} if exc.status_code == 429 else None) from exc


def _validate_time_filter(value):
    if value is None:
        return None
    if len(value) > 40 or "T" not in value:
        raise HTTPException(status_code=422, detail="Time filter must be an RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Time filter must be an RFC 3339 timestamp") from exc
    if parsed.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Time filter must include a UTC offset")
    return parsed.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class LegalHoldUpdate(BaseModel):
    hold: StrictBool


@router.get("/retention/evidence/{evidence_id}/protection")
async def evidence_protection(
    tenant_id: str, evidence_id: str,
    principal: Principal = Depends(_tenant_permission("tenant:manage")),
):
    try:
        return inspect_evidence_protection(tenant_id=tenant_id, evidence_id=evidence_id, principal=principal)
    except RetentionEvidenceNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RetentionAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/usage", dependencies=[Depends(admit_local_event_work)])
async def operational_usage(
    tenant_id: str, since: datetime, until: datetime,
    source_id: str | None = Query(default=None, min_length=1, max_length=128),
    principal: Principal = Depends(_tenant_permission("tenant:manage")),
):
    if since.utcoffset() is None or until.utcoffset() is None or not timedelta(0) < until - since <= timedelta(days=1):
        raise HTTPException(status_code=422, detail="Use an offset-aware interval of at most 24 hours")
    return _service_call(inspect_usage, tenant_id=tenant_id, principal=principal,
                         since=since, until=until, source_id=source_id)


@router.get("/outbox/health")
async def outbox_health(
    tenant_id: str,
    principal: Principal = Depends(_tenant_permission("tenant:manage")),
):
    return _service_call(inspect_outbox_health, tenant_id=tenant_id, principal=principal)


@router.post("/retention/outbox/archive")
async def archive_outbox(
    tenant_id: str, completed_before: datetime, limit: int = Query(default=100, ge=1, le=100),
    principal: Principal = Depends(_tenant_permission("tenant:manage")),
):
    try:
        return archive_completed(
            tenant_id=tenant_id, principal=principal, completed_before=completed_before, limit=limit,
        )
    except RetentionAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.put("/retention/evidence/{evidence_id}/legal-hold")
async def update_legal_hold(
    tenant_id: str, evidence_id: str, update: LegalHoldUpdate, request: Request,
    principal: Principal = Depends(_tenant_permission("tenant:manage")),
):
    try:
        return set_legal_hold(
            tenant_id=tenant_id, evidence_id=evidence_id, hold=update.hold,
            principal=principal, request_id=_request_id(request),
            source_ip=request.client.host if request.client else None,
        )
    except RetentionEvidenceNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RetentionAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/retention/expire")
async def expire_evidence(
    tenant_id: str, request: Request,
    principal: Principal = Depends(_tenant_permission("tenant:manage")),
):
    try:
        return apply_retention(
            tenant_id=tenant_id, principal=principal, request_id=_request_id(request),
            source_ip=request.client.host if request.client else None,
        )
    except RetentionAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(admit_local_event_work)])
async def ingest(tenant_id: str, request: Request):
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")
    try:
        async with timeout(5 if local_capacity_enabled() else None):
            raw_body = await _bounded_body(request)
    except TimeoutError as exc:
        raise HTTPException(408, "Local event body read timed out") from exc
    result = _service_call(
        ingest_signed_event,
        tenant_id=tenant_id,
        key_id=request.headers.get("X-Sentinel-Key-Id"),
        timestamp=request.headers.get("X-Sentinel-Timestamp"),
        nonce=request.headers.get("X-Sentinel-Nonce"),
        signature=request.headers.get("X-Sentinel-Signature"),
        method=request.method,
        path=request.url.path,
        raw_body=raw_body,
        request_id=_request_id(request),
        source_ip=request.client.host if request.client else None,
    )
    return result


@router.get("", dependencies=[Depends(admit_local_event_work)])
async def query_events(
    tenant_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    source_id: str | None = Query(default=None, min_length=1, max_length=128),
    since: str | None = Query(default=None, max_length=40),
    until: str | None = Query(default=None, max_length=40),
    principal: Principal = Depends(_tenant_permission("events:read")),
):
    since_value, until_value = _validate_time_filter(since), _validate_time_filter(until)
    if since_value and until_value and since_value > until_value:
        raise HTTPException(status_code=422, detail="since must be no later than until")
    events = _service_call(
        list_events, tenant_id=principal.tenant_id, limit=limit, offset=offset,
        source_id=source_id, since=since_value, until=until_value,
        actor_id=principal.user_id, request_id=_request_id(request),
        source_ip=request.client.host if request.client else None,
    )
    return {"count": len(events), "events": events}


@router.get("/{event_id}", dependencies=[Depends(admit_local_event_work)])
async def get_one_event(
    tenant_id: str,
    event_id: str,
    request: Request,
    principal: Principal = Depends(_tenant_permission("events:read")),
):
    event = _service_call(
        get_event, tenant_id=principal.tenant_id, event_id=event_id,
        actor_id=principal.user_id, request_id=_request_id(request),
        source_ip=request.client.host if request.client else None,
    )
    if event is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return event


@router.post("/{event_id}/replay", dependencies=[Depends(admit_local_event_work)])
async def replay_one_event(
    tenant_id: str,
    event_id: str,
    request: Request,
    principal: Principal = Depends(_tenant_permission("events:replay")),
):
    result = _service_call(replay_event,
        tenant_id=principal.tenant_id,
        event_id=event_id,
        actor_id=principal.user_id,
        request_id=_request_id(request),
        source_ip=request.client.host if request.client else None,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return result
