"""HTTP endpoints for tenant investigation cases."""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.cases import incidents, service
from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/cases", tags=["investigation cases"])


class CaseDraftCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)

    @field_validator("title")
    @classmethod
    def validate_title(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("title must not be blank")
        return value


class InvestigationCase(BaseModel):
    tenant_id: str
    case_id: str
    title: str
    created_by: str
    created_at: str
    case_type: Literal["investigation"]
    status: Literal["draft", "open", "closed", "cancelled"]
    revision: int
    updated_at: str


class CaseTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    status: Literal["open", "closed", "cancelled"]
    revision: int = Field(strict=True, ge=1, lt=2_147_483_647)
    reason: str = Field(min_length=1, max_length=500)


class CaseAlertLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=500)


class CaseAlertLink(BaseModel):
    alert_id: str
    linked_by: str
    linked_at: str


def call_case_operation(function, tenant_id, request, principal, **kwargs):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    request_id = request.headers.get("X-Request-ID")
    if not request_id or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    try:
        return function(
            principal=principal, request_id=request_id,
            source_ip=request.client.host if request.client else None, **kwargs,
        )
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("", response_model=InvestigationCase, status_code=201)
async def create_case_draft(tenant_id: str, payload: CaseDraftCreate, request: Request,
                            principal: Principal = Depends(require_permission("cases:create"))):
    return call_case_operation(service.create_draft, tenant_id, request, principal, title=payload.title)


@router.get("", response_model=list[InvestigationCase])
async def list_cases(
    tenant_id: str, request: Request,
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(require_permission("cases:read")),
):
    return call_case_operation(service.list_cases, tenant_id, request, principal,
                               limit=limit, offset=offset)


@router.get("/{case_id}", response_model=InvestigationCase)
async def get_case_draft(tenant_id: str, request: Request, case_id: str = Path(min_length=1, max_length=128),
                         principal: Principal = Depends(require_permission("cases:read"))):
    return call_case_operation(service.get_draft, tenant_id, request, principal, case_id=case_id)


@router.post("/{case_id}/transitions", response_model=InvestigationCase,
             dependencies=[Depends(require_permission("cases:read"))])
async def transition_case(
    tenant_id: str, payload: CaseTransitionRequest, request: Request,
    case_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(require_permission("cases:transition")),
):
    return call_case_operation(service.transition_case, tenant_id, request, principal,
                 case_id=case_id, **payload.model_dump())


@router.put("/{case_id}/alerts/{alert_id}", response_model=CaseAlertLink,
            dependencies=[Depends(require_permission("cases:read")),
                          Depends(require_permission("alerts:read"))])
async def put_case_alert(
    tenant_id: str, payload: CaseAlertLinkRequest, request: Request,
    case_id: str = Path(min_length=1, max_length=128),
    alert_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(require_permission("cases:link")),
):
    return call_case_operation(service.link_alert, tenant_id, request, principal,
                 case_id=case_id, alert_id=alert_id, reason=payload.reason)


@router.get("/{case_id}/alerts", response_model=list[CaseAlertLink],
            dependencies=[Depends(require_permission("alerts:read"))])
async def get_case_alerts(
    tenant_id: str, request: Request, case_id: str = Path(min_length=1, max_length=128),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(require_permission("cases:read")),
):
    return call_case_operation(service.list_alert_links, tenant_id, request, principal,
                 case_id=case_id, limit=limit, offset=offset)


class IncidentReview(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    revision: int = Field(strict=True, ge=0, lt=2_147_483_647)
    rubric_version: str = Field(min_length=1, max_length=32)
    compromise: Literal["not_established", "suspected", "confirmed"]
    business_impact: Literal["none", "limited", "material"]
    investigation_priority: Literal["low", "normal", "high", "urgent"] | None = None
    evidence_refs: list[str] = Field(min_length=1, max_length=20)
    rationale: str = Field(min_length=1, max_length=1000)

    @field_validator("evidence_refs")
    @classmethod
    def validate_evidence_refs(cls, refs):
        if len(set(refs)) != len(refs) or any(not ref or len(ref) > 128 for ref in refs):
            raise ValueError("Evidence references must be distinct, nonempty identifiers")
        return refs


@router.post("/{case_id}/incident-decisions", status_code=201,
             dependencies=[Depends(require_permission("cases:read")), Depends(require_permission("alerts:read"))])
async def review_incident(
    tenant_id: str, payload: IncidentReview, request: Request,
    case_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(require_permission("cases:classify")),
):
    return call_case_operation(incidents.record_decision, tenant_id, request, principal,
                               case_id=case_id, **payload.model_dump())


@router.get("/{case_id}/incident-decisions", dependencies=[Depends(require_permission("alerts:read"))])
async def incident_history(
    tenant_id: str, request: Request, case_id: str = Path(min_length=1, max_length=128),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(require_permission("cases:read")),
):
    return call_case_operation(incidents.decision_history, tenant_id, request, principal,
                               case_id=case_id, limit=limit, offset=offset)
