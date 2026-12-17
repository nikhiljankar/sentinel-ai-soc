"""H1 regression: no documented endpoint may crash (HTTP 500) on hostile input.

Mirrors what the OWASP ZAP active scan does: for every route in the OpenAPI document,
send a schema-shaped body and then one mutation per field (huge/negative integers,
NUL bytes, oversized text, injection strings, nested junk) plus hostile query values,
signed in as a tenant administrator. 4xx is fine, 503 (an unavailable optional
backend such as search) is fine; an unhandled exception or a 500 is a failure.
"""
import copy

from test_api_security import auth

INTS = [2**63, 10**30, -2**63, -1, 0]
STRS = ["\x00", "A" * 5000, "' OR 1=1--", "../../../../etc/passwd", "\U0001F600" + chr(0x202E), "%00", "{{7*7}}", ""]
QUERY_VALUES = ["99999999999999999999999", "-99999999999999999999", "\x00", "A" * 3000]


def _example(schema, defs, depth=0):
    if "$ref" in schema:
        return _example(defs[schema["$ref"].split("/")[-1]], defs, depth)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in schema:
            return _example(next((s for s in schema[key] if s.get("type") != "null"), schema[key][0]), defs, depth)
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {k: _example(v, defs, depth + 1) for k, v in schema.get("properties", {}).items()} if depth < 4 else {}
    if kind == "array":
        return [_example(schema.get("items", {}), defs, depth + 1)] if depth < 4 else []
    if kind == "integer":
        return max(1, schema.get("minimum", 1))
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return True
    return "x" * max(1, schema.get("minLength", 1))


def _mutations(body):
    for key, value in body.items():
        if isinstance(value, bool):
            bad_values = [None, "x"]
        elif isinstance(value, (int, float)):
            bad_values = INTS
        elif isinstance(value, str):
            bad_values = STRS
        else:
            bad_values = [None, 10**30, "x" * 5000, {"a": {"b": {"c": [1] * 100}}}]
        for bad in bad_values:
            mutated = copy.deepcopy(body)
            mutated[key] = bad
            yield f"{key}={str(bad)[:20]!r}", mutated
        if isinstance(value, dict):
            for label, inner in _mutations(value):
                mutated = copy.deepcopy(body)
                mutated[key] = inner
                yield f"{key}.{label}", mutated


def test_no_endpoint_crashes_on_hostile_input(api_env, monkeypatch):
    client, token, _ = api_env
    from backend.main import app
    from backend.threat_intel import feeds
    from backend.vulnerabilities import kev

    def offline(*_args, **_kwargs):
        raise feeds.FeedError("offline in tests")
    monkeypatch.setattr(feeds, "download", offline)  # no real downloads from this test
    monkeypatch.setattr(kev, "download", offline)
    document = app.openapi()
    defs = document.get("components", {}).get("schemas", {})
    headers = auth(token("subject-a"))
    failures, sent = [], 0
    for path, operations in document["paths"].items():
        for method, operation in operations.items():
            if method not in ("get", "post", "patch", "put", "delete"):
                continue
            url = path.replace("{tenant_id}", "tenant_default")
            for parameter in operation.get("parameters", []):
                if parameter.get("in") == "path":
                    url = url.replace("{" + parameter["name"] + "}", "x1")
            schema = operation.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
            base = _example(schema, defs) if schema else None
            cases = [("valid", {"json": base})]
            if isinstance(base, dict):
                cases += [(label, {"json": body}) for label, body in _mutations(base)]
            for parameter in operation.get("parameters", []):
                if parameter.get("in") == "query":
                    cases += [(f"?{parameter['name']}={value[:12]!r}", {"params": {parameter["name"]: value}})
                              for value in QUERY_VALUES]
            for label, kwargs in cases:
                sent += 1
                try:
                    response = client.request(method.upper(), url, headers=headers, **kwargs)
                except Exception as exc:  # noqa: BLE001 - an unhandled exception is the failure we look for
                    failures.append(f"{method.upper()} {path} [{label}] raised {type(exc).__name__}: {str(exc)[:80]}")
                    continue
                if response.status_code >= 500 and response.status_code != 503:
                    failures.append(f"{method.upper()} {path} [{label}] -> HTTP {response.status_code}")
    assert sent > 800, f"only {sent} requests sent; is the OpenAPI document complete?"
    assert not failures, f"{len(failures)} crashes:\n" + "\n".join(failures[:25])
