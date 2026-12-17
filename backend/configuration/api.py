"""Tenant feature administration."""

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from backend.cases.api import call_case_operation
from backend.configuration import features
from backend.identity.auth import Principal, require_permission

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/features", tags=["tenant configuration"])


class FeatureChange(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    enabled: StrictBool | None
    revision: int = Field(strict=True, ge=0, lt=2_147_483_647)
    reason: str = Field(min_length=1, max_length=500)


@router.get("/{feature}")
async def read_feature(tenant_id: str, feature: features.Feature, request: Request,
                       principal: Principal = Depends(require_permission("tenant:manage"))):
    return call_case_operation(features.get_feature, tenant_id, request, principal, feature=feature)


@router.put("/{feature}")
async def change_feature(tenant_id: str, feature: features.Feature, payload: FeatureChange, request: Request,
                         principal: Principal = Depends(require_permission("tenant:manage"))):
    return call_case_operation(features.set_feature, tenant_id, request, principal, feature=feature,
                               **payload.model_dump())


@router.get("/{feature}/history")
async def read_feature_history(
    tenant_id: str, feature: features.Feature, request: Request,
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=10000),
    principal: Principal = Depends(require_permission("tenant:manage")),
):
    return call_case_operation(features.feature_history, tenant_id, request, principal,
                               feature=feature, limit=limit, offset=offset)
