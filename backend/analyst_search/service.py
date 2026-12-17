"""Execute and audit authorized, bounded queries against the search projection."""

import logging
import time
from contextlib import closing, contextmanager
from time import perf_counter_ns

from backend.analyst_search import access, aggregation, cursors
from backend.analyst_search.aggregation_plan import AggregationPlan
from backend.analyst_search.fields import FIELDS
from backend.analyst_search.query import query_dsl
from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.errors import EventServiceError

_logger = logging.getLogger(__name__)


def _execute(client, index, body, tenant):
    response = client.search(index=index, body=body, params={"allow_partial_search_results": "false"})
    if response.get("timed_out") or response.get("_shards", {}).get("failed"):
        raise RuntimeError("Incomplete index response")
    rows = response["hits"]["hits"]
    if len(rows) > body["size"] or any(row["_source"]["tenant_id"] != tenant for row in rows):
        raise RuntimeError("Unexpected index response")
    return rows, response["hits"].get("total")


def _format(hit, fields):
    source = hit["_source"]
    result = {}
    for field in fields:
        value = source
        for part in field.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if value is not None:
            result[field] = value
    return result


def _search(principal, plan, cursor_context):
    if not plan.authorized(principal.permissions):
        raise EventServiceError(403, "Search field access denied")
    tenant = principal.tenant_id
    key = cursors.signing_key()
    with _reader(tenant) as (client, index):
        scope = cursors.scope_for(principal, plan, index, cursor_context)
        after, seen, expires_at = None, 0, int(time.time()) + cursors.CURSOR_LIFETIME
        if plan.cursor is not None:
            try:
                after, seen, expires_at = cursors.read(key, scope, plan.cursor)
            except ValueError as exc:
                raise EventServiceError(422, "Invalid search cursor") from exc

        limit = min(plan.limit, plan.result_cap - seen)
        hits, total = _execute(client, index, query_dsl(plan, tenant, after, limit + 1), tenant)
        page = hits[:limit]
        next_cursor = None
        if len(hits) > limit and seen + limit < plan.result_cap:
            next_cursor = cursors.issue(key, scope, page[-1]["sort"], seen + limit, expires_at)
        return {"events": [_format(hit, plan.fields) for hit in page],
                "count": len(page), "total": total, "next_cursor": next_cursor,
                "result_limit_reached": len(hits) > limit and seen + limit >= plan.result_cap}


def _aggregate(principal, plan):
    limits = aggregation.Limits.from_environment()
    aggregation.validate(plan, principal.permissions, limits)
    with aggregation.aggregation_slot(limits), _reader(principal.tenant_id) as (client, index):
        return aggregation.execute(client, index, plan, principal.tenant_id, limits)


def _detail(principal, event_id):
    tenant = principal.tenant_id
    fields = [name for name, rule in FIELDS.items() if rule.permission in principal.permissions]
    with _reader(tenant) as (client, index):
        rows, _ = _execute(client, index, {
            "query": {"bool": {"filter": [{"term": {"tenant_id": tenant}},
                                         {"term": {"event_id": event_id}}]}},
            "_source": ["tenant_id", *fields], "size": 1, "timeout": "2s",
            "track_total_hits": False,
        }, tenant)
    if not rows:
        raise EventServiceError(404, "Projected event not found")
    if rows[0]["_source"]["event_id"] != event_id:
        raise RuntimeError("Unexpected event identity")
    return _format(rows[0], fields)




@contextmanager
def _reader(tenant):
    client, index = access.open_reader(tenant)
    with closing(client):
        yield client, index


def run(principal, operation, argument, request_id, cursor_context=None):
    if "events:read" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")

    started = perf_counter_ns()
    failure = None
    failure_type = None
    category = "unclassified"
    try:
        if isinstance(argument, EventServiceError):
            raise argument
        if operation == "detail":
            value = _detail(principal, argument)
        elif isinstance(argument, AggregationPlan):
            value = _aggregate(principal, argument)
        else:
            value = _search(principal, argument, cursor_context)
    except EventServiceError as exc:
        failure = exc
        failure_type = type(exc).__name__
    except Exception as exc:
        category = exc.category if isinstance(exc, aggregation.AggregationBackendError) else "unclassified"
        failure_type = type(exc).__name__
        failure = EventServiceError(503, "Analyst search unavailable")

    duration = (perf_counter_ns() - started) // 1000
    analytics = "; mode=aggregation" if isinstance(argument, AggregationPlan) else ""
    outcome = "success" if failure is None else "failure" if failure.status_code >= 500 else "denied"
    try:
        with get_database_backend().transaction() as connection:
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user", actor_id=principal.user_id,
                action=f"event.search.{operation}", resource_type="search_projection",
                request_id=request_id, outcome=outcome,
                reason=f"elapsed_us={duration}; status={failure.status_code if failure else 200}{analytics}",
            )
    except Exception as exc:
        elapsed = (perf_counter_ns() - started) // 1000
        _logger.warning("analyst_search_failure operation=%s request_id=%r elapsed_us=%d error_type=%s category=audit_write_failure",
                        operation, request_id, elapsed, type(exc).__name__)
        raise EventServiceError(503, "Analyst search unavailable") from exc
    if failure is not None:
        if failure.status_code == 503:
            _logger.warning("analyst_search_failure operation=%s request_id=%r elapsed_us=%d error_type=%s category=%s",
                            operation, request_id, duration, failure_type, category)
        raise failure
    return value
