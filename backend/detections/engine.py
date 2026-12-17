"""Bounded, deterministic condition evaluation for detection rules.

The engine is pure: the same normalized event always produces the same match
result. Field paths are resolved over a two-root context ({"event", "payload"})
with a bounded depth, and every clause produces a JSON-safe rationale entry.
Evaluation errors fail closed (no match) and are surfaced to the caller.
"""
import re

ENGINE_VERSION = "sentinel-detection-engine/1"
_MAX_PATH_DEPTH = 6
_MAX_OBSERVED_TEXT = 200


class RuleEvaluationError(Exception):
    """A rule could not be evaluated safely; treated as a non-match by callers."""


def _json_safe(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)[:_MAX_OBSERVED_TEXT]


_MAX_MATCH_TEXT = 4096
_PATTERNS = {}


def _pattern(expression):
    compiled = _PATTERNS.get(expression)
    if compiled is None:
        compiled = _PATTERNS[expression] = re.compile(expression, re.IGNORECASE)
    return compiled


EXPANDED_COMMAND_LINE = "fields.process.command_line.expanded"


def resolve_field(context, path):
    """Resolve a dotted path over nested dicts with a bounded depth.

    "fields.<name>" reads a source field by its full namespaced name (names such as
    process.command_line contain dots, so they cannot be walked as a path).
    """
    if not isinstance(path, str) or not path:
        raise RuleEvaluationError("empty field path")
    if path == EXPANDED_COMMAND_LINE:  # virtual: command line plus anything hidden in an encoding
        from backend.detections.decode import expanded_command_line
        return expanded_command_line(resolve_field(context, "fields.process.command_line"))
    if path.startswith("fields."):
        payload = context.get("payload") if isinstance(context, dict) else None
        extensions = payload.get("extensions") if isinstance(payload, dict) else None
        fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
        return fields.get(path[len("fields."):]) if isinstance(fields, dict) else None
    current = context
    for depth, part in enumerate(path.split(".")):
        if depth + 1 > _MAX_PATH_DEPTH:
            raise RuleEvaluationError("field path exceeds the supported depth")
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _compare(clause, observed):
    operator, expected = clause["op"], clause["value"]
    if operator == "exists":
        return observed is not None
    if observed is None:
        return False
    if operator == "eq":
        return _json_safe(observed) == _json_safe(expected)
    if operator == "neq":
        return _json_safe(observed) != _json_safe(expected)
    if operator == "in":
        return _json_safe(observed) in (_json_safe(item) for item in expected)
    if operator in ("contains", "startswith", "matches"):
        if not isinstance(observed, str):
            return False
        text = observed[:_MAX_MATCH_TEXT]
        values = expected if isinstance(expected, list) else [expected]
        if operator == "matches":
            return any(_pattern(value).search(text) for value in values)
        lowered = text.lower()
        if operator == "contains":
            return any(str(value).lower() in lowered for value in values)
        return any(lowered.startswith(str(value).lower()) for value in values)
    if operator in ("gte", "lte"):
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            return False
        if isinstance(expected, bool) or not isinstance(expected, (int, float)):
            raise RuleEvaluationError("numeric operator requires a numeric rule value")
        return observed >= expected if operator == "gte" else observed <= expected
    raise RuleEvaluationError("unsupported operator")


def _evaluate_node(node, context):
    """(matched, matched-clause records) for a clause, an all/any group or a not."""
    if "field" in node:
        observed = resolve_field(context, node["field"])
        outcome = _compare(node, observed)
        return outcome, ([{"field": node["field"], "op": node["op"], "expected": _json_safe(node["value"]),
                           "observed": _json_safe(observed)}] if outcome else [])
    (kind, items), = node.items()
    if kind == "not":
        inner, _records = _evaluate_node(items, context)
        return (not inner), []
    if kind == "all":  # stop at the first miss: hundreds of imported rules stay cheap per event
        records = []
        for item in items:
            matched, found = _evaluate_node(item, context)
            if not matched:
                return False, []
            records += found
        return True, records
    results = [_evaluate_node(item, context) for item in items]
    return any(matched for matched, _ in results), [record for matched, records in results if matched for record in records]


def evaluate(rule, context):
    """Return (matched, matched_clause_records) for one rule against a context.

    Conditions are an all/any group of clauses; items may themselves be nested all/any groups or a
    {"not": item} (used by imported Sigma rules). Raises RuleEvaluationError when a rule cannot be
    evaluated; callers must treat that as a non-match and record the failure.
    """
    return _evaluate_node(rule.condition, context)
