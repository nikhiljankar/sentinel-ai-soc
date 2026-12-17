import time
from types import SimpleNamespace

import pytest

from backend.analyst_search import cursors
from backend.analyst_search.query import SearchRequest, query_dsl


def test_search_uses_registry_and_tenant_bound_cursor():
    raw = {"start": "2026-12-10T00:00:00Z", "end": "2026-12-11T00:00:00Z",
           "text": "authentication failure",
           "filters": [{"field": "network.destination_ip", "op": "eq", "value": "2001:0db8::2"}],
           "fields": ["event_id", "actor.identity"]}
    plan = SearchRequest.model_validate(raw)
    query = query_dsl(plan, "tenant_a", None, 26)
    assert query["query"]["bool"]["filter"][0] == {"term": {"tenant_id": "tenant_a"}}
    assert query["query"]["bool"]["filter"][-1] == {"term": {"network.destination_ip": "2001:db8::2"}}
    assert query["query"]["bool"]["must"][0]["multi_match"]["fields"] == ["summary"]
    assert "_source" in query and "canonical_payload" not in query["_source"]

    principal = SimpleNamespace(tenant_id="tenant_a", user_id="analyst")
    scope = cursors.scope_for(principal, plan, "index-v1")
    key = b"0" * 32
    expiry = int(time.time()) + 60
    token = cursors.issue(key, scope, [1234, "evt_x"], 25, expiry)
    assert cursors.read(key, scope, token) == ([1234, "evt_x"], 25, expiry)
    with pytest.raises(ValueError, match="Invalid search cursor"):
        cursors.read(key, cursors.scope_for(principal, plan, "index-v2"), token)
    with pytest.raises(ValueError, match="Invalid search cursor"):
        cursors.read(key, scope, cursors.issue(key, scope, [1234, "evt_x"], 25, expiry - 120))
    with pytest.raises(ValueError, match="Invalid search cursor"):
        cursors.read(key, scope, "AA" + token[2:])
