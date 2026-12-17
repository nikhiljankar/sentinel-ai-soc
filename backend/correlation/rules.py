"""Versioned correlation rule definitions.

Correlation rules are tenant-owned, versioned and immutable once published.
Rule *evaluation* is declarative: a bounded condition (field/op/value clauses
over the canonical event contract) is matched against persisted events. No
arbitrary code execution is supported.
"""
import re
from dataclasses import dataclass

SEVERITIES = ("info", "low", "medium", "high", "critical")
CORRELATION_TYPES = ("time_window", "entity", "pattern")
GROUPING_MODES = ("none", "entity", "pattern")
OPERATORS = ("eq", "neq", "in", "gte", "lte", "exists")
_RULE_ID = re.compile(r"^crl_[a-z0-9_]{3,64}$")
_MAX_CLAUSES = 16
_MIN_WINDOW_SECONDS = 1
_MAX_WINDOW_SECONDS = 604800  # 7 days
_MIN_EVENTS = 1
_MAX_EVENTS = 10000


@dataclass(frozen=True)
class CorrelationRule:
    """Logical correlation rule; stable identity across versions."""

    rule_id: str
    name: str
    description: str
    enabled: bool


@dataclass(frozen=True)
class CorrelationRuleVersion:
    """Immutable rule version; published versions are never overwritten."""

    rule_id: str
    version: int
    status: str
    configuration: dict
    correlation_type: str
    grouping_mode: str
    severity: str
    created_at: str
    published_at: str | None
    created_by: str | None


def _validate_clause(clause, where):
    if not isinstance(clause, dict) or set(clause) != {"field", "op", "value"}:
        raise ValueError(f"{where}: clause must have exactly field/op/value")
    if not isinstance(clause["field"], str) or not clause["field"] or len(clause["field"]) > 64:
        raise ValueError(f"{where}: field is invalid")
    if clause["op"] not in OPERATORS:
        raise ValueError(f"{where}: unsupported operator")
    if clause["op"] == "in" and not (
        isinstance(clause["value"], list) and 1 <= len(clause["value"]) <= 16
    ):
        raise ValueError(f"{where}: in-operator requires a bounded value list")


def _validate_condition(condition, where):
    if not isinstance(condition, dict) or len(condition) != 1:
        raise ValueError(f"{where}: condition must be a single all/any combinator")
    (kind, clauses), = condition.items()
    if kind not in ("all", "any"):
        raise ValueError(f"{where}: combinator must be all or any")
    if not isinstance(clauses, list) or not 1 <= len(clauses) <= _MAX_CLAUSES:
        raise ValueError(f"{where}: condition must contain 1..{_MAX_CLAUSES} clauses")
    for index, clause in enumerate(clauses):
        _validate_clause(clause, f"{where}.clauses[{index}]")


def _validate_time_window(time_window, where):
    if not isinstance(time_window, dict) or set(time_window) != {"window_size_seconds"}:
        raise ValueError(f"{where}: time_window must have exactly window_size_seconds")
    window = time_window["window_size_seconds"]
    if isinstance(window, bool) or not isinstance(window, int) or not _MIN_WINDOW_SECONDS <= window <= _MAX_WINDOW_SECONDS:
        raise ValueError(f"{where}: window_size_seconds must be an integer between {_MIN_WINDOW_SECONDS} and {_MAX_WINDOW_SECONDS}")


def _validate_grouping(grouping, correlation_type, where):
    if not isinstance(grouping, dict) or set(grouping) != {"mode", "key_source"}:
        raise ValueError(f"{where}: grouping must have exactly mode and key_source")
    mode = grouping["mode"]
    if mode not in GROUPING_MODES:
        raise ValueError(f"{where}: grouping mode is invalid")
    key_source = grouping["key_source"]
    if mode == "none":
        if key_source is not None:
            raise ValueError(f"{where}: none grouping must not define a key source")
    elif mode in ("entity", "pattern"):
        if not isinstance(key_source, str) or not key_source.strip() or len(key_source) > 200:
            raise ValueError(f"{where}: {mode} grouping requires a bounded key source")
    if correlation_type == "pattern" and mode == "none":
        raise ValueError(f"{where}: pattern correlation requires an explicit grouping mode and key")


def validate_configuration(configuration, correlation_type):
    if not isinstance(configuration, dict):
        raise ValueError("configuration must be an object")
    expected = {"correlation_type", "time_window", "grouping", "condition", "severity", "min_events", "max_events"}
    if set(configuration) != expected:
        raise ValueError(f"configuration must contain exactly {sorted(expected)}")
    if configuration["correlation_type"] != correlation_type:
        raise ValueError("configuration correlation_type does not match rule correlation_type")
    _validate_time_window(configuration["time_window"], "configuration.time_window")
    _validate_grouping(configuration["grouping"], correlation_type, "configuration.grouping")
    _validate_condition(configuration["condition"], "configuration.condition")
    if configuration["severity"] not in SEVERITIES:
        raise ValueError("configuration severity is invalid")
    for name in ("min_events", "max_events"):
        value = configuration[name]
        if isinstance(value, bool) or not isinstance(value, int) or not _MIN_EVENTS <= value <= _MAX_EVENTS:
            raise ValueError(f"configuration {name} must be an integer between {_MIN_EVENTS} and {_MAX_EVENTS}")
    if configuration["min_events"] > configuration["max_events"]:
        raise ValueError("configuration min_events must not exceed max_events")


def _validate_rule(rule):
    if not _RULE_ID.fullmatch(rule.rule_id):
        raise ValueError(f"rule_id is invalid: {rule.rule_id}")
    if not isinstance(rule.name, str) or not rule.name.strip() or len(rule.name) > 200:
        raise ValueError(f"{rule.rule_id}: name is required and bounded")
    if not isinstance(rule.description, str) or not rule.description.strip() or len(rule.description) > 2000:
        raise ValueError(f"{rule.rule_id}: description is required and bounded")
    if not isinstance(rule.enabled, bool):
        raise ValueError(f"{rule.rule_id}: enabled must be a boolean")


def _validate_version(rule_id, version):
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValueError(f"{rule_id}: version must be a positive integer")


def validate_rule_version(rule, version, status, configuration, correlation_type, grouping_mode, severity, created_by):
    _validate_rule(rule)
    _validate_version(rule.rule_id, version)
    if status not in ("draft", "published", "superseded", "disabled"):
        raise ValueError(f"{rule.rule_id}: status is invalid")
    if not isinstance(created_by, str) or not created_by.strip() or len(created_by) > 128:
        raise ValueError(f"{rule.rule_id}: created_by is required and bounded")
    validate_configuration(configuration, correlation_type)
    if grouping_mode not in GROUPING_MODES:
        raise ValueError(f"{rule.rule_id}: grouping mode is invalid")
    if severity not in SEVERITIES:
        raise ValueError(f"{rule.rule_id}: severity is invalid")
