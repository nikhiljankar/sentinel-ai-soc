from dataclasses import replace
from datetime import UTC, datetime

import pytest

from backend.analyst_search import aggregation
from backend.analyst_search.aggregation_plan import Group
from backend.analyst_search.sentiql.compiler import compile_query
from backend.analyst_search.sentiql.lexer import QueryError
from backend.events.errors import EventServiceError

PREFIX = "SecurityEvents | where Timestamp >= ago(24h)"
NOW = datetime(2026, 12, 10, tzinfo=UTC)
LIMITS = aggregation.Limits(10, 2, 10, 168, 1000, 1)


def compile(suffix):
    return compile_query(PREFIX + " | " + suffix, reference=NOW, page_size=5)


def execute(plan, response, limits=LIMITS):
    class Client:
        def search(self, *, index, body, params):
            assert index == "events-v1" and body["size"] == 0
            assert params == {"allow_partial_search_results": "false"}
            assert body["query"]["bool"]["filter"][0] == {"term": {"tenant_id": "tenant-a"}}
            if plan.groups:
                assert body["aggs"]["groups"]["composite"]["size"] == limits.buckets + 1
            assert body["track_total_hits"] is True
            return {"timed_out": False, "_shards": {"failed": 0}, "took": 1, **response}

    return aggregation.execute(Client(), "events-v1", plan, "tenant-a", limits)


def grouped(*pairs):
    return {"aggregations": {"groups": {"buckets": [
        {"key": {"g0": key}, "doc_count": count} for key, count in pairs
    ]}}, "hits": {"total": {"relation": "eq", "value": sum(count for _, count in pairs)}}}


def test_compiles_and_sorts_complete_exact_counts():
    plan = compile("summarize TotalEvents = count() by Username | where TotalEvents > 5"
                   " | sort by TotalEvents desc | take 2")
    aggregation.validate(plan, {"events:read"}, LIMITS)
    assert plan.groups[0].field == "actor.identity"
    result = execute(plan, grouped(("cara", 6), ("bob", 7), ("alice", 7), ("dean", 4)))
    assert result["rows"] == [{"Username": "alice", "TotalEvents": 7},
                              {"Username": "bob", "TotalEvents": 7}]
    assert result["matching_rows"] == 3
    assert result["rows_truncated"] and result["count_exact"]
    assert result["next_cursor"] is None


@pytest.mark.parametrize(("expression", "interval", "kind", "timezone"), [
    ("bin(Timestamp, 1h)", "3600s", "fixed_interval", "UTC"),
    ('bin(Timestamp, 2d, "UTC")', "172800s", "fixed_interval", "UTC"),
    ("calendar_bin(Timestamp, month)", "month", "calendar_interval", "UTC"),
    ('calendar_bin(Timestamp, day, "Asia/Kolkata")', "day", "calendar_interval", "Asia/Kolkata"),
])
def test_time_bin_plan_and_response(expression, interval, kind, timezone):
    plan = compile(f"summarize count() by {expression} | sort by Timestamp asc")
    aggregation.validate(plan, {"events:read"}, LIMITS)
    with pytest.raises(EventServiceError) as denied:
        aggregation.validate(plan, set(), LIMITS)
    assert denied.value.status_code == 403
    assert aggregation._dsl(plan, "tenant-a", LIMITS)["aggs"]["groups"]["composite"]["sources"] == [
        {"g0": {"date_histogram": {"field": "event_time", kind: interval, "time_zone": timezone}}},
    ]
    result = execute(plan, grouped((3600000, 3), (0, 2)))
    assert result["rows"] == [
        {"Timestamp": "1970-01-01T00:00:00.000+00:00", "Count": 2},
        {"Timestamp": "1970-01-01T01:00:00.000+00:00", "Count": 3},
    ]
    assert execute(plan, grouped())["rows"] == []
    with pytest.raises(RuntimeError, match="Invalid aggregate group"):
        execute(plan, grouped((None, 1)))


def test_exact_count_zero_and_failure_handling():
    plan = compile("count")
    assert execute(plan, {"hits": {"total": {"value": 0, "relation": "eq"}}})["rows"] == [{"Count": 0}]
    explicit = compile("summarize Count = count() | sort by Count DESC")
    assert explicit.count_alias == "Count" and explicit.descending
    with pytest.raises(RuntimeError, match="Inexact total"):
        execute(plan, {"hits": {"total": {"value": 10000, "relation": "gte"}}})
    for response in ({"timed_out": True}, {"_shards": {"failed": 1}}, {"terminated_early": True}):
        with pytest.raises(RuntimeError, match="Incomplete"):
            execute(plan, response)


@pytest.mark.parametrize(('response', 'category'), [
    ({'timed_out': True}, 'timeout_or_missing_status'),
    ({'terminated_early': True}, 'terminated_early'),
    ({'_shards': {'failed': 1}}, 'failed_or_missing_shards'),
    ({'hits': {'total': {'value': 10000, 'relation': 'gte'}}}, 'inexact_total'),
])
def test_incomplete_backend_response_has_safe_diagnostic_category(response, category):
    with pytest.raises(aggregation.AggregationBackendError) as failure:
        execute(compile('count'), response)
    assert failure.value.category == category


def test_failure_audit_and_log_do_not_disclose_exception_text(monkeypatch, caplog):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from backend.analyst_search import service

    def fail(*args):
        raise aggregation.AggregationBackendError('sensitive-event-value', 'bucket_total_mismatch')

    monkeypatch.setattr(service, '_aggregate', fail)
    monkeypatch.setattr(service, 'get_database_backend', lambda: SimpleNamespace(transaction=lambda: nullcontext(None)))
    audit = []
    monkeypatch.setattr(service, 'append_event_audit', lambda *args, **kwargs: audit.append(kwargs))
    principal = SimpleNamespace(permissions={'events:read'}, tenant_id='tenant-a', user_id='user-a')
    with pytest.raises(EventServiceError) as failure:
        service.run(principal, 'sentiql', compile('count'), 'request-a')
    assert failure.value.status_code == 503
    assert 'bucket_total_mismatch' in caplog.text
    assert "request_id='request-a'" in caplog.text
    assert 'elapsed_us=' in caplog.text and 'error_type=AggregationBackendError' in caplog.text
    assert 'sensitive-event-value' not in caplog.text
    assert 'sensitive-event-value' not in str(audit)
    assert audit[0]['outcome'] == 'failure'


def test_audit_outage_logs_safe_request_context_and_fails_closed(monkeypatch, caplog):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from backend.analyst_search import service

    monkeypatch.setattr(service, '_aggregate', lambda *args: {'rows': [{'Count': 3}]})
    monkeypatch.setattr(service, 'get_database_backend', lambda: SimpleNamespace(transaction=lambda: nullcontext(None)))
    def fail_audit(*args, **kwargs):
        raise RuntimeError('sensitive-audit-value')
    monkeypatch.setattr(service, 'append_event_audit', fail_audit)
    principal = SimpleNamespace(permissions={'events:read'}, tenant_id='tenant-a', user_id='user-a')
    with pytest.raises(EventServiceError) as failure:
        service.run(principal, 'sentiql', compile('count'), 'request-b')
    assert failure.value.status_code == 503
    assert "request_id='request-b'" in caplog.text
    assert 'elapsed_us=' in caplog.text and 'error_type=RuntimeError' in caplog.text
    assert 'category=audit_write_failure' in caplog.text
    assert 'sensitive-audit-value' not in caplog.text


def test_capacity_limits_and_unauthorized_group():
    plan = compile("summarize count() by Username")
    with pytest.raises(EventServiceError) as exceeded:
        execute(plan, grouped(("alice", 2), ("bob", 3)), replace(LIMITS, buckets=1))
    assert exceeded.value.status_code == 422
    incomplete = grouped(("alice", 2))
    incomplete["hits"]["total"]["value"] = 3
    with pytest.raises(RuntimeError, match="Incomplete or non-scalar"):
        execute(plan, incomplete)
    with pytest.raises(EventServiceError) as denied:
        aggregation.validate(plan, set(), LIMITS)
    assert denied.value.status_code == 403
    with pytest.raises(EventServiceError) as forbidden:
        aggregation.validate(replace(plan, groups=(Group("Summary", "summary"),)), {"events:read"}, LIMITS)
    assert forbidden.value.status_code == 403
    with aggregation.aggregation_slot(LIMITS):
        with pytest.raises(EventServiceError) as busy, aggregation.aggregation_slot(LIMITS):
            pytest.fail("Concurrency budget was bypassed")
    assert busy.value.status_code == 429
    with aggregation.aggregation_slot(LIMITS):
        pass


@pytest.mark.parametrize("suffix", [
    "summarize A = sum(Severity) by Username",
    "summarize Summary = count()",
    "summarize count() by EventID",
    "summarize count() by Username, actor.identity",
    "summarize count() by Username, Category, Outcome",
    "summarize count(), count()",
    "summarize count() by Username | where Username == \"alice\"",
    "summarize count() | where Count == true",
    "summarize count() | where Count != 1",
    "summarize count() | sort by Username",
    "summarize count() | summarize count()",
    "take 1 | count",
    "project Username | count",
    "count | take 101",
    "summarize count() by bin(Timestamp, 0h)",
    "summarize count() by bin(Timestamp, 8d)",
    "summarize count() by bin(Timestamp, -1)",
    "summarize count() by bin(Timestamp, now())",
    "summarize count() by bin(Summary, 1h)",
    "summarize count() by bin(canonical_payload, 1h)",
    "summarize count() by bin(IngestedAt, 1h)",
    "summarize count() by bin(Timestamp, 1h), calendar_bin(Timestamp, day)",
    'summarize count() by bin(Timestamp, 1h, "Asia/Kolkata")',
    "summarize count() by calendar_bin(Timestamp, minute)",
    'summarize count() by calendar_bin(Timestamp, day, "Mars/Olympus")',
    'summarize count() by calendar_bin(Timestamp, day, "+05:30")',
])
def test_rejects_unrepresentable_analytics(suffix):
    with pytest.raises(QueryError):
        compile(suffix)


def test_api_rejects_aggregation_page_size_before_execution(api_env, monkeypatch):
    from fastapi import HTTPException
    from backend.analyst_search import api
    from test_api_security import auth

    async def verify_rejected(principal, operation, argument, request, cursor_context=None):
        assert isinstance(argument, EventServiceError) and argument.status_code == 422
        raise HTTPException(argument.status_code, argument.detail)

    client, token, _ = api_env
    monkeypatch.setattr(api, "_run", verify_rejected)
    response = client.post("/api/v1/tenants/tenant_default/search/events/sentiql",
                           headers=auth(token("subject-a")),
                           json={"query": PREFIX + " | count", "page_size": 1})
    assert response.status_code == 422
