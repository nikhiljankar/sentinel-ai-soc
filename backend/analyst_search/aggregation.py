"""Exact, bounded analytics using a single OpenSearch search request."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import operator
import os
from threading import Lock

from backend.analyst_search.aggregation_plan import MAX_BUCKETS, MAX_GROUP_FIELDS, MAX_ROWS
from backend.analyst_search.fields import FIELDS
from backend.analyst_search.query import query_dsl
from backend.events.errors import EventServiceError

_COMPARISON = {"==": operator.eq, ">": operator.gt, ">=": operator.ge,
               "<": operator.lt, "<=": operator.le}
_lock = Lock()
_active = 0


class AggregationBackendError(RuntimeError):
    """A fixed, non-sensitive category for a rejected backend response."""

    def __init__(self, message, category):
        super().__init__(message)
        self.category = category


def _setting(name, default, maximum):
    value = int(os.environ.get(f"SENTINEL_AGG_{name}", default))
    if not 1 <= value <= maximum:
        raise ValueError("Invalid analyst aggregation configuration")
    return value


@dataclass(frozen=True)
class Limits:
    buckets: int
    groups: int
    rows: int
    hours: int
    timeout_ms: int
    concurrency: int

    @classmethod
    def from_environment(cls):
        return cls(
            _setting("BUCKETS", 250, MAX_BUCKETS),
            _setting("GROUPS", 2, MAX_GROUP_FIELDS),
            _setting("ROWS", 100, MAX_ROWS),
            _setting("HOURS", 168, 168),
            _setting("TIMEOUT_MS", 2000, 2000),
            _setting("CONCURRENCY", 2, 8),
        )


def validate(plan, permissions, limits):
    if not plan.search.authorized(permissions) or any(
        FIELDS[group.field].permission not in permissions
        or (not FIELDS[group.field].aggregatable if group.time_bin is None else
            FIELDS[group.field].kind != "timestamp" or group.field != plan.search.time_field)
        for group in plan.groups
    ):
        raise EventServiceError(403, "Aggregation field access denied")
    if len(plan.groups) > limits.groups or (plan.search.end - plan.search.start).total_seconds() > limits.hours * 3600:
        raise EventServiceError(422, "Aggregation exceeds the configured group or time-window limit")
    if plan.take is not None and plan.take > limits.rows:
        raise EventServiceError(422, "Aggregation exceeds the configured row limit")


@contextmanager
def aggregation_slot(limits):
    global _active
    with _lock:
        if _active >= limits.concurrency:
            raise EventServiceError(429, "Analyst aggregation capacity busy")
        _active += 1
    try:
        yield
    finally:
        with _lock:
            _active -= 1


def _source(group):
    if group.time_bin is None:
        return {"terms": {"field": group.field, "missing_bucket": True}}
    return {"date_histogram": {
        "field": group.field,
        group.time_bin.kind: group.time_bin.interval,
        "time_zone": group.time_bin.timezone,
    }}


def _dsl(plan, tenant, limits):
    body = {
        "query": query_dsl(plan.search, tenant, None, 0)["query"],
        "size": 0, "track_total_hits": True, "timeout": f"{limits.timeout_ms}ms",
    }
    if plan.groups:
        body["aggs"] = {"groups": {"composite": {
            "size": limits.buckets + 1,
            "sources": [{f"g{index}": _source(group)} for index, group in enumerate(plan.groups)],
        }}}
    return body


def _count(value):
    if type(value) is not int or value < 0:
        raise AggregationBackendError("Invalid aggregate count", "invalid_count")
    return value


def _group_value(group, value):
    if group.time_bin is None and (value is None or isinstance(value, str)):
        return value
    if group.time_bin is not None and type(value) is int:
        try:
            start = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=value)
            return start.isoformat(timespec="milliseconds")
        except OverflowError as exc:
            raise AggregationBackendError("Invalid time bucket", "invalid_group") from exc
    raise AggregationBackendError("Invalid aggregate group", "invalid_group")


def _group_rows(response, plan, limits):
    buckets = response["aggregations"]["groups"]["buckets"]
    if len(buckets) > limits.buckets:
        raise EventServiceError(422, "Aggregation exceeds the bucket limit; narrow the query")
    rows = []
    seen = set()
    for bucket in buckets:
        key = tuple(_group_value(group, bucket["key"][f"g{index}"]) for index, group in enumerate(plan.groups))
        if key in seen:
            raise AggregationBackendError("Invalid aggregate group", "invalid_group")
        seen.add(key)
        row = {group.name: value for group, value in zip(plan.groups, key)}
        row[plan.count_alias] = _count(bucket["doc_count"])
        rows.append(row)
    return rows


def execute(client, index, plan, tenant, limits):
    response = client.search(index=index, body=_dsl(plan, tenant, limits),
                             params={"allow_partial_search_results": "false"})
    if response.get("timed_out") is not False:
        raise AggregationBackendError("Incomplete aggregation response", "timeout_or_missing_status")
    if response.get("terminated_early"):
        raise AggregationBackendError("Incomplete aggregation response", "terminated_early")
    if response.get("_shards", {}).get("failed") != 0:
        raise AggregationBackendError("Incomplete aggregation response", "failed_or_missing_shards")

    total = response["hits"]["total"]
    if total["relation"] != "eq":
        raise AggregationBackendError("Inexact total", "inexact_total")
    matched_events = _count(total["value"])
    if plan.groups:
        rows = _group_rows(response, plan, limits)
        # The registry only allows scalar group fields, and nulls have a bucket.
        if sum(row[plan.count_alias] for row in rows) != matched_events:
            raise AggregationBackendError("Incomplete or non-scalar aggregation", "bucket_total_mismatch")
    else:
        rows = [{plan.count_alias: matched_events}]

    scanned = len(rows)
    rows = [row for row in rows if all(
        _COMPARISON[item.operator](row[plan.count_alias], item.threshold) for item in plan.predicates
    )]
    # Group-key order breaks count ties and keeps nulls last.
    rows.sort(key=lambda row: tuple((row[group.name] is None, row[group.name]) for group in plan.groups))
    if plan.order is not None:
        valued = [row for row in rows if row[plan.order] is not None]
        valued.sort(key=lambda row: row[plan.order], reverse=plan.descending)
        rows = valued + [row for row in rows if row[plan.order] is None]

    limit = plan.take if plan.take is not None else limits.rows
    columns = []
    for group in plan.groups:
        column = {"name": group.name, "type": FIELDS[group.field].kind, "field": group.field}
        if group.time_bin is not None:
            column.update(interval=group.time_bin.interval, interval_kind=group.time_bin.kind,
                          timezone=group.time_bin.timezone)
        columns.append(column)
    columns.append({"name": plan.count_alias, "type": "integer", "function": "count"})
    return {
        "result_type": "aggregation", "columns": columns, "rows": rows[:limit], "count_exact": True,
        "rows_truncated": len(rows) > limit, "matching_rows": len(rows), "next_cursor": None,
        "execution": {"took_ms": _count(response["took"]), "buckets_evaluated": scanned if plan.groups else 0,
                      "complete": True},
    }
