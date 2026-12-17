"""Deterministic correlation evaluation and stable group identity.

The engine is pure: the same event, rule version and window always produce the
same group identity and match result. Field paths resolve over a two-root
context ({"event", "payload"}) with bounded depth. Evaluation errors fail
closed (no match, no group mutation) and are surfaced to the caller.

Group identity is derived from the canonical group identity
(tenant, logical rule, immutable rule version, grouping mode, grouping key,
time window) via a collision-resistant digest. A database uniqueness
constraint over the actual identity columns is the collision backstop, so a
digest collision can never silently merge two different groups.
"""
import hashlib
import json
from datetime import UTC, datetime

from backend.events.contracts import utc_text

ENGINE_VERSION = "sentinel-correlation-engine/1"
_MAX_PATH_DEPTH = 6
_MAX_OBSERVED_TEXT = 200


class CorrelationEngineError(Exception):
    """A rule could not be evaluated safely; treated as a non-match."""


def _json_safe(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)[:_MAX_OBSERVED_TEXT]


def resolve_field(context, path):
    """Resolve a dotted path over nested dicts with a bounded depth.

    Roots are ``event`` and ``payload``; missing fields resolve to None.
    """
    if not isinstance(path, str) or not path:
        raise CorrelationEngineError("empty field path")
    parts = path.split(".")
    if parts[0] not in ("event", "payload"):
        raise CorrelationEngineError("field path must start with event or payload")
    current = context
    for depth, part in enumerate(parts):
        if depth + 1 > _MAX_PATH_DEPTH:
            raise CorrelationEngineError("field path exceeds the supported depth")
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
    if operator in ("gte", "lte"):
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            return False
        if isinstance(expected, bool) or not isinstance(expected, (int, float)):
            raise CorrelationEngineError("numeric operator requires a numeric rule value")
        return observed >= expected if operator == "gte" else observed <= expected
    raise CorrelationEngineError("unsupported operator")


def evaluate(condition, context):
    """Return (matched, matched_clause_records) for one condition against a context.

    Raises CorrelationEngineError when the condition cannot be evaluated;
    callers treat that as a non-match and record the failure.
    """
    if not isinstance(condition, dict) or len(condition) != 1:
        raise CorrelationEngineError("condition must be a single all/any combinator")
    (kind, clauses), = condition.items()
    if kind not in ("all", "any"):
        raise CorrelationEngineError("combinator must be all or any")
    if not isinstance(clauses, list) or not 1 <= len(clauses) <= 16:
        raise CorrelationEngineError("condition must contain 1..16 clauses")
    outcomes = []
    matched_clauses = []
    for clause in clauses:
        observed = resolve_field(context, clause["field"])
        outcome = _compare(clause, observed)
        outcomes.append(outcome)
        if outcome:
            matched_clauses.append({
                "field": clause["field"], "op": clause["op"],
                "expected": _json_safe(clause["value"]),
                "observed": _json_safe(observed),
            })
    matched = all(outcomes) if kind == "all" else any(outcomes)
    return matched, matched_clauses


def _epoch_seconds(value):
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise CorrelationEngineError("timestamps must include a UTC offset")
        return int(value.astimezone(UTC).timestamp())
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    raise CorrelationEngineError("window basis must be a timestamp or epoch seconds")


def tumbling_window(basis_value, window_size_seconds):
    """Return (window_start_epoch, window_end_epoch, time_window_identity).

    Tumbling windows are deterministic: the same basis and window size always
    yield the same window, which keeps late and out-of-order events mapping to
    the same stable group.
    """
    if isinstance(window_size_seconds, bool) or not isinstance(window_size_seconds, int) or window_size_seconds < 1:
        raise CorrelationEngineError("window_size_seconds must be a positive integer")
    epoch = _epoch_seconds(basis_value)
    window_start = (epoch // window_size_seconds) * window_size_seconds
    window_end = window_start + window_size_seconds
    return window_start, window_end, str(window_start)


def _event_basis(event, window_size_seconds):
    """Pick the deterministic window basis: event_time when available, else ingested_at."""
    event_time = resolve_field(event, "event.event_time")
    ingested_at = resolve_field(event, "event.ingested_at")
    basis = event_time if event_time is not None else ingested_at
    return tumbling_window(basis, window_size_seconds)


def canonical_identity(tenant_id, rule_id, rule_version, grouping_mode, grouping_key, time_window_identity):
    """Unambiguous canonical serialization of the group identity.

    Named keys with sorted serialization avoid ambiguous string concatenation.
    """
    document = {
        "tenant_id": tenant_id,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "grouping_mode": grouping_mode,
        "grouping_key": grouping_key,
        "time_window_identity": time_window_identity,
    }
    payload = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def group_id(tenant_id, rule_id, rule_version, grouping_mode, grouping_key, time_window_identity):
    """Deterministic, collision-resistant group identifier (256-bit digest)."""
    return "cgr_" + canonical_identity(
        tenant_id, rule_id, rule_version, grouping_mode, grouping_key, time_window_identity,
    )


def normalize_grouping_key(value):
    """Normalize a grouping key to a stable, bounded representation."""
    if value is None:
        return ""
    text = str(value).strip().lower()
    return text[:512]


def event_context(event, source):
    """Build the two-root evaluation context from a canonical event dict."""
    event_time = event.get("event_time")
    observed_at = event.get("observed_at")
    ingested_at = event.get("ingested_at")
    if isinstance(event_time, str):
        event_time = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
    if isinstance(observed_at, str):
        observed_at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    if isinstance(ingested_at, str):
        ingested_at = datetime.fromisoformat(ingested_at.replace("Z", "+00:00"))
    return {
        "event": {
            "event_time": utc_text(event_time) if event_time else None,
            "observed_at": utc_text(observed_at),
            "ingested_at": utc_text(ingested_at),
            "category": event.get("category"),
            "source_event_id": event.get("source_event_id"),
            "idempotency_key": event.get("idempotency_key"),
            "workload_id": source.get("workload_id"),
            "source_id": source.get("source_id"),
            "source_instance_id": source.get("source_instance_id"),
            "product": source.get("product"),
            "connector_id": source.get("connector_id"),
        },
        "payload": event.get("payload", {}),
    }
