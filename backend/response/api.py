"""Case-scoped HTTP access to human response recommendations and approvals."""

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.cases.api import call_case_operation
from backend.identity.auth import Principal, require_permission
from backend.response import service

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/cases/{case_id}/recommendations",
    tags=["response recommendations"],
)


class RecommendationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    recommendation: str = Field(min_length=1, max_length=1000)


class ApprovalCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=500)


class Approval(BaseModel):
    approved_by: str
    approved_at: str
    reason: str


class Recommendation(BaseModel):
    case_id: str
    recommendation_id: str
    recommendation: str
    recommended_by: str
    recommended_at: str
    approval: Approval | None


@router.post("", response_model=Recommendation, status_code=201,
             dependencies=[Depends(require_permission("cases:read"))])
async def create_recommendation(
    tenant_id: str, payload: RecommendationCreate, request: Request,
    case_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(require_permission("response:recommend")),
):
    return call_case_operation(service.recommend, tenant_id, request, principal,
                               case_id=case_id, recommendation=payload.recommendation)


@router.get("", response_model=list[Recommendation])
async def list_recommendations(
    tenant_id: str, request: Request, case_id: str = Path(min_length=1, max_length=128),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(require_permission("cases:read")),
):
    return call_case_operation(service.list_recommendations, tenant_id, request, principal,
                               case_id=case_id, limit=limit, offset=offset)


@router.get("/{recommendation_id}", response_model=Recommendation)
async def read_recommendation(
    tenant_id: str, request: Request,
    case_id: str = Path(min_length=1, max_length=128),
    recommendation_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(require_permission("cases:read")),
):
    return call_case_operation(service.get_recommendation, tenant_id, request, principal,
                               case_id=case_id, recommendation_id=recommendation_id)


@router.post("/{recommendation_id}/approval", response_model=Approval, status_code=201,
             dependencies=[Depends(require_permission("cases:read"))])
async def approve_recommendation(
    tenant_id: str, payload: ApprovalCreate, request: Request,
    case_id: str = Path(min_length=1, max_length=128),
    recommendation_id: str = Path(min_length=1, max_length=128),
    principal: Principal = Depends(require_permission("response:approve")),
):
    return call_case_operation(service.approve, tenant_id, request, principal,
                               case_id=case_id, recommendation_id=recommendation_id,
                               reason=payload.reason)
