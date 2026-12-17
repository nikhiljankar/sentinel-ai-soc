"""Authenticated API surface for tenant-scoped, evidence-based analysis."""
import logging
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request

from backend.ai.config import AIConfig, ModelRoute
from backend.ai.contracts import AnalysisRequest, AnalysisResponse
from backend.ai.gateway import AIGateway, AIRequestError, audit_ai_request
from backend.identity.auth import Principal, require_permission

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/ai", tags=["AI"])


@router.post("/analyze", response_model=AnalysisResponse)
async def analyze(tenant_id: str, payload: AnalysisRequest, request: Request,
                  principal: Principal = Depends(require_permission("assets:read"))):
    if tenant_id != principal.tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    request_id = request.headers.get("X-Request-ID")
    if request_id is None or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    metadata = {"request_id": request_id,
                "source_ip": request.client.host if request.client else None}
    started = time.monotonic()
    route: ModelRoute | None = None
    usage = cost = None
    try:
        gateway = AIGateway(AIConfig.from_environment())
        route = gateway.select_route(principal.tenant_id, payload.model_id)
        response, latency_ms, route = await gateway.analyze(principal, payload, request_id, route=route)
        usage, cost = response.usage, response.estimated_cost
        audit_ai_request(tenant_id=principal.tenant_id, actor_id=principal.user_id,
                         request_id=request_id, source_ip=metadata["source_ip"], status="success",
                         latency_ms=latency_ms, route=route, requested_model_id=payload.model_id,
                         usage=usage, estimated_cost=cost)
        return response
    except (AIRequestError, ValueError) as exc:
        error = exc if isinstance(exc, AIRequestError) else AIRequestError(
            "ai_configuration_invalid", status_code=503)
        latency_ms = round((time.monotonic() - started) * 1000, 2)
        try:
            audit_ai_request(tenant_id=principal.tenant_id, actor_id=principal.user_id,
                             request_id=request_id, source_ip=metadata["source_ip"], status="failure",
                             latency_ms=latency_ms, route=route, requested_model_id=payload.model_id,
                             usage=usage, estimated_cost=cost,
                             failure_category=error.category)
        except Exception as audit_error:
            logger.error("AI request failed and audit could not be persisted (request_id=%s)", request_id)
            raise HTTPException(status_code=503, detail="AI service unavailable") from audit_error
        raise HTTPException(status_code=error.status_code,
                            detail={"code": error.category, "request_id": request_id}) from exc
    except Exception as exc:
        latency_ms = round((time.monotonic() - started) * 1000, 2)
        try:
            audit_ai_request(tenant_id=principal.tenant_id, actor_id=principal.user_id,
                             request_id=request_id, source_ip=metadata["source_ip"], status="failure",
                             latency_ms=latency_ms, route=route, requested_model_id=payload.model_id,
                             failure_category="gateway_internal_error")
        except Exception as audit_error:
            logger.error("AI gateway failure could not be audited (request_id=%s)", request_id)
            raise HTTPException(status_code=503, detail="AI service unavailable") from audit_error
        logger.exception("AI gateway internal failure (request_id=%s)", request_id)
        raise HTTPException(status_code=503,
                            detail={"code": "ai_service_unavailable", "request_id": request_id}) from exc


@router.get("/models")
async def approved_models(tenant_id: str, principal: Principal = Depends(require_permission("assets:read"))):
    """Models this tenant may use (no endpoints or credentials are exposed)."""
    if tenant_id != principal.tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    try:
        config = AIConfig.from_environment()
    except ValueError:
        return {"models": [], "configured": False}
    models = [{"model_id": model_id, "provider": config.routes[model_id].provider,
               "available": config.routes[model_id].available}
              for model_id in sorted(config.tenant_models.get(principal.tenant_id, set()))
              if "security_analysis" in config.routes[model_id].capabilities]
    return {"models": models, "configured": True}
