"""Semantic analysis for SentiQL aggregation."""

import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from backend.analyst_search.aggregation_plan import (
    MAX_GROUP_FIELDS, MAX_PREDICATES, MAX_ROWS, AggregationPlan, CountPredicate, Group, TimeBin,
)
from backend.analyst_search.fields import FIELDS
from backend.analyst_search.query import SearchRequest
from backend.analyst_search.sentiql.lexer import QueryError, Token
from backend.analyst_search.sentiql.parser import Aggregate, Bin, Pipeline, Sort, Take, Where
from backend.analyst_search.sentiql.semantics import ALIASES, _position, analyze, resolve

_ALIAS = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}")
_ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)+")


def _time_bin(expression, field, search):
    if FIELDS[field].kind != "timestamp" or field != search.time_field:
        raise QueryError("Time bins require the timestamp field used in the query window", expression.field)
    interval = expression.interval.value
    timezone = expression.timezone.value if expression.timezone else "UTC"
    if not expression.calendar:
        seconds = int(interval[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[interval[-1]]
        if not 1 <= seconds <= 7 * 86400:
            raise QueryError("Fixed intervals must be between one second and seven days", expression.interval)
        if timezone != "UTC":
            raise QueryError("Fixed intervals use UTC; use calendar_bin for local alignment", expression.timezone)
        return TimeBin(f"{seconds}s", "fixed_interval")
    interval = interval.lower()
    if interval not in ("day", "week", "month", "quarter", "year"):
        raise QueryError("Expected day, week, month, quarter or year", expression.interval)
    if timezone != "UTC":
        if not _ZONE.fullmatch(timezone) or timezone.startswith(("posix/", "right/")):
            raise QueryError("Unsupported IANA timezone", expression.timezone)
        try:
            ZoneInfo(timezone)
        except ZoneInfoNotFoundError as exc:
            raise QueryError("Unsupported IANA timezone", expression.timezone) from exc
    return TimeBin(interval, "calendar_interval", timezone)


def compile_aggregation(tree, stage, reference, cursor):
    aggregate = tree.operations[stage]
    if cursor is not None:
        raise QueryError("Aggregation cursors are not supported", aggregate.alias)
    prefix = tree.operations[:stage]
    for item in prefix:
        if not isinstance(item, Where):
            raise QueryError("Only where may precede aggregation", _position(item))
    search = SearchRequest.model_validate(analyze(Pipeline(tree.dataset, prefix), reference))

    alias = aggregate.alias.value
    if not _ALIAS.fullmatch(alias) or alias.lower() in FIELDS or alias.lower() in ALIASES:
        raise QueryError("Invalid aggregation alias or field collision", aggregate.alias)
    if len(aggregate.groups) > MAX_GROUP_FIELDS:
        extra = aggregate.groups[MAX_GROUP_FIELDS]
        raise QueryError("At most two grouping fields are supported", extra.field if isinstance(extra, Bin) else extra)
    groups = []
    for expression in aggregate.groups:
        token = expression.field if isinstance(expression, Bin) else expression
        field = resolve(token)
        time_bin = _time_bin(expression, field, search) if isinstance(expression, Bin) else None
        if (time_bin is None and not FIELDS[field].aggregatable) or any(group.field == field for group in groups):
            raise QueryError("Field cannot be grouped or is already grouped", token)
        groups.append(Group(token.value, field, time_bin))

    predicates = []
    order = take = None
    descending = False
    for item in tree.operations[stage + 1:]:
        if isinstance(item, Aggregate):
            raise QueryError("Only one aggregation stage is supported", item.alias)
        if take is not None:
            raise QueryError("Take must be the final operation", _position(item))
        if isinstance(item, Where):
            if (order is not None or item.field.value.lower() != alias.lower()
                    or len(predicates) >= MAX_PREDICATES):
                raise QueryError("Use up to four count filters before sorting", item.field)
            token = item.value
            if not isinstance(token, Token) or token.kind != "number" or not token.value.isdecimal():
                raise QueryError("Count filters require a nonnegative integer", item.comparison)
            op = item.comparison.value
            if op not in ("==", ">", ">=", "<", "<="):
                raise QueryError("Unsupported count comparison", item.comparison)
            predicates.append(CountPredicate(op, int(token.value)))
        elif isinstance(item, Sort):
            if order is not None:
                raise QueryError("Only one aggregate sort is supported", item.field)
            if item.field.value.lower() == alias.lower():
                order = alias
            else:
                field = resolve(item.field)
                order = next((group.name for group in groups if group.field == field), None)
                if order is None:
                    raise QueryError("Sort field is absent from the aggregate output", item.field)
            descending = item.direction == "desc"
        elif isinstance(item, Take):
            literal = item.count.value
            if not literal.isdecimal() or not 1 <= int(literal) <= MAX_ROWS:
                raise QueryError("Aggregate take requires an integer from 1 to 100", item.count)
            take = int(literal)
        else:
            raise QueryError("Unsupported operation after aggregation", _position(item))

    return AggregationPlan(search, alias, tuple(groups), tuple(predicates), order, descending, take)
