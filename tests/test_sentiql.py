from datetime import UTC, datetime

import pytest

from backend.analyst_search.query import query_dsl
from backend.analyst_search.sentiql.compiler import compile_query
from backend.analyst_search.sentiql.lexer import QueryError, lex
from backend.analyst_search.sentiql.parser import RelativeTime, Where, parse

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)
BASE = "SecurityEvents | where Timestamp >= ago(24h)"


def compile(source):
    return compile_query(source, reference=NOW, page_size=5)


def test_tokenization_and_typed_tree():
    tree = parse(BASE + r' | where Username == "alice\u0020\"admin\""')
    assert isinstance(tree.operations[0], Where)
    assert isinstance(tree.operations[0].value, RelativeTime)
    assert tree.operations[1].value.value == 'alice "admin"'
    assert [token.kind for token in lex("12 true -1.5 false")] == [
        "number", "boolean", "number", "boolean", "eof",
    ]


def test_compile_relative_intersection_projection_and_take():
    plan = compile('SecurityEvents | where Username == "alice" | where Timestamp >= ago(48h)'
                   ' | where Timestamp > ago(24h) | where Timestamp < ago(1h)'
                   ' | where SourceIP == "2001:0db8::2"'
                   ' | project Timestamp, EventUID, Username, Summary | sort by Timestamp asc | take 12')
    assert plan.start == datetime(2026, 12, 9, 12, tzinfo=UTC)
    assert plan.end == datetime(2026, 12, 10, 11, tzinfo=UTC)
    assert plan.start_exclusive and plan.result_cap == 12 and plan.limit == 5
    assert plan.fields == ["event_time", "event_id", "actor.identity", "summary"]
    assert plan.sort == "event_time" and plan.direction == "asc"
    assert plan.filters[1].value == "2001:db8::2"
    assert not plan.authorized(frozenset())
    assert plan.authorized({"events:read"})
    filters = query_dsl(plan, "verified", None, 6)["query"]["bool"]["filter"]
    assert filters[0] == {"term": {"tenant_id": "verified"}}
    assert set(filters[1]["range"]["event_time"]) == {"gt", "lt"}


@pytest.mark.parametrize(("query", "error"), [
    ("Other | where Timestamp >= ago(2h)", "Unsupported dataset"),
    (BASE + r' | where Username == "\q"', "Invalid or oversized string literal"),
    (BASE + '\n| where Username == @', r"Unexpected character \(line 2, column 21\)"),
    (BASE + ' | where Username == "unterminated', "Malformed string literal"),
    (BASE + " | extend Timestamp", "Unsupported pipeline operation"),
    (BASE + " | where Username == now()", "Expected a literal"),
    (BASE + " | where Username == true", "requires a string"),
    (BASE + " | where Username == 3", "requires a string"),
    (BASE + ' | where Username != "alice"', "Unsupported field comparison"),
    (BASE + ' | where DestinationIP == "256.1.2.3"', "Invalid value"),
    (BASE + ' | where tenant_id == "tenant_b"', "Unsupported analyst field"),
    (BASE + " | project canonical_payload", "Unsupported analyst field"),
    (BASE + " | project EventCode", "Unsupported analyst field"),
    (BASE + " | project EventID, EventUID", "Duplicate projected field"),
    (BASE + " | sort by Username asc", "Unsupported or repeated sort field"),
    (BASE + " | project EventID | sort by Timestamp", "absent from the preceding projection"),
    (BASE + ' | project EventID | where Username == "alice"', "Where must precede"),
    (BASE + " | take 1 | project EventID", "Take must be the final operation"),
    (BASE + " | take 0", "Take requires"),
    (BASE + " | take 1001", "Take requires"),
    ("SecurityEvents | where Timestamp > ago(8d)", "Relative duration"),
    (BASE + " | where IngestedAt < ago(1h)", "single timestamp field"),
    ("SecurityEvents | where Timestamp <= ago(2h)", "Unsupported time comparison"),
    ('SecurityEvents | where Timestamp > "2026-01-01T00:00:00"', "Invalid offset-aware timestamp"),
    (BASE + " | where Timestamp < ago(48h)", "positive interval"),
    ("SecurityEvents | take 2", "lower time bound"),
    (BASE + " | where Timestamp >= ago(1h)" * 14, "pipeline limit"),
    (BASE + " | project EventID" + ",EventID" * 140, "token limit"),
    (BASE + " " * 4096, "4096 bytes"),
])
def test_rejects_unsafe_or_unrepresentable_queries(query, error):
    with pytest.raises(QueryError, match=error):
        compile(query)


def test_cursor_namespace_binds_query_and_reference():
    from types import SimpleNamespace

    from backend.analyst_search.cursors import scope_for

    principal = SimpleNamespace(tenant_id="tenant-a", user_id="analyst")
    source = BASE + " | take 10"
    plan = compile(source)
    context = ["sentiql", source, NOW.isoformat()]
    assert scope_for(principal, plan, "index", context) != scope_for(principal, plan, "index")
    assert scope_for(principal, plan, "index", context) != scope_for(
        principal, plan, "index", ["sentiql", source + " ", NOW.isoformat()],
    )
