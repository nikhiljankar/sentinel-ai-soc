"""Authenticated API for the tenant's search projection."""

from asyncio import timeout
from datetime import UTC

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from backend.analyst_search import service
from backend.analyst_search.aggregation_plan import AggregationPlan
from backend.analyst_search.query import SearchRequest
from backend.analyst_search.sentiql.compiler import compile_query
from backend.analyst_search.sentiql.lexer import QueryError
from backend.events.api import _request_id, _tenant_permission
from backend.events.contracts import utc_now
from backend.events.errors import EventServiceError
from backend.events.local_capacity import admit_local_event_work
from backend.identity.auth import Principal

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/search/events", tags=["analyst search"],
                   dependencies=[Depends(admit_local_event_work)])


async def _run(principal, operation, argument, request, cursor_context=None):
    try:
        return await run_in_threadpool(service.run, principal, operation, argument, _request_id(request), cursor_context)
    except EventServiceError as exc:
        headers = {"Retry-After": "2"} if exc.status_code in (429, 503) else None
        raise HTTPException(exc.status_code, exc.detail, headers=headers) from exc


async def _read_body(request):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "Content-Type must be application/json")
    body = bytearray()
    try:
        async with timeout(3):
            async for chunk in request.stream():
                if len(body) + len(chunk) > 8192:
                    raise HTTPException(413, "Search request exceeds 8 KiB")
                body.extend(chunk)
    except TimeoutError as exc:
        raise HTTPException(408, "Search request body timed out") from exc
    return bytes(body)


@router.post("")
async def search_events(request: Request, principal: Principal = Depends(_tenant_permission("events:read"))):
    body = await _read_body(request)
    try:
        plan = SearchRequest.model_validate_json(body)
    except ValidationError:
        plan = EventServiceError(422, "Invalid analyst search request")
    return await _run(principal, "query", plan, request)


class SentiQLRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=4096)
    page_size: int = Field(default=25, strict=True, ge=1, le=100)
    cursor: str | None = Field(default=None, max_length=2048)
    reference_time: AwareDatetime | None = None

    @field_validator("reference_time", mode="before")
    @classmethod
    def validate_reference_format(cls, value):
        if value is not None and (not isinstance(value, str) or "T" not in value or len(value) > 40):
            raise ValueError("Expected an offset-aware reference timestamp")
        return value

    @model_validator(mode="after")
    def validate_continuation(self):
        if (self.cursor is None) != (self.reference_time is None):
            raise ValueError("A continuation needs both cursor and reference time")
        if self.reference_time is not None:
            self.reference_time = self.reference_time.astimezone(UTC)
        return self


@router.post("/sentiql")
async def execute_sentiql(request: Request, principal: Principal = Depends(_tenant_permission("events:read"))):
    body = await _read_body(request)
    try:
        options = SentiQLRequest.model_validate_json(body)
        reference = options.reference_time or utc_now()
        plan = compile_query(options.query, reference=reference, page_size=options.page_size, cursor=options.cursor)
    except QueryError as exc:
        return await _run(principal, "sentiql", EventServiceError(422, str(exc)), request)
    except (ValidationError, OverflowError):
        return await _run(principal, "sentiql", EventServiceError(422, "Invalid SentiQL request"), request)
    if isinstance(plan, AggregationPlan) and "page_size" in options.model_fields_set:
        return await _run(principal, "sentiql", EventServiceError(422, "Use take to limit aggregation rows"), request)
    reference_text = reference.isoformat()
    results = await _run(principal, "sentiql", plan, request, ["sentiql", options.query, reference_text])
    return {**results, "reference_time": reference_text}


@router.get("/{event_id}")
async def event_detail(request: Request, event_id: str = Path(min_length=1, max_length=200),
                       principal: Principal = Depends(_tenant_permission("events:read"))):
    return await _run(principal, "detail", event_id, request)
